#!/usr/bin/env python3
"""KVN-HUB Panel - Web interface for managing VPN tunnels.

Standard library only - no external pip dependencies.

The panel provides:
- Summary table of all VPNs with status and controls
- Per-VPN settings forms (driver-specific)
- Connect/disconnect controls
- DNS domain configuration
- Client creation/deletion

Clients are stored in /opt/kvn/clients/<id>/client.json.
VPN type is determined by the 'type' field and handled by the appropriate driver.
"""
import glob
import html
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from email.parser import BytesParser
from email.policy import default as EMAIL_POLICY
from urllib.parse import parse_qs

from drivers import get_driver, get_driver_for_client, all_drivers, DriverRegistry


MAX_POST_BYTES = 2 * 1024 * 1024

HOST_IP = os.environ.get("KVN_HOST_IP", "0.0.0.0")
FAKE_RANGE = "100.64.0.0/10"
DATA_DIR = os.environ.get("KVN_DIR", "/opt/kvn")
PANEL_PORT = int(os.environ.get("KVN_PORT", "8080"))
PANEL_URL = f"http://{HOST_IP}:{PANEL_PORT}/"
DOMAIN_RX = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
LISTEN = ("0.0.0.0", PANEL_PORT)
CLIENTS_DIR = os.path.join(DATA_DIR, "clients")
CLIENTS_GLOB = os.path.join(CLIENTS_DIR, "*/client.json")
DNS_MAP = "/var/lib/kvn/dns-map.json"
DELETED_DIR = "/var/lib/kvn/deleted"
COMPOSE_FILE = os.path.join(DATA_DIR, "compose.yaml")
DOCKER_NET = "kvn"

ID_RX = re.compile(r"^[a-z][a-z0-9-]{1,19}$")
HOST_RX = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
PSK_PLACEHOLDER = "********"

HINTS = {
    "anyconnect": [
        (r"Login failed|Authentication failed|Invalid username or password|auth.*fail",
         "Gateway rejected login: check username and password."),
        (r"certificate.*(request|required)|No client certificate|SSL certificate",
         "Gateway requires client certificate or rejected it."),
        (r"Failed to connect|Connection refused|timed out|Failed to open HTTPS|Name or service not known",
         "Cannot connect to AnyConnect gateway."),
        (r"User input required in non-interactive mode|Group .* not found|authgroup",
         "Gateway requested data not provided (group, 2FA?)."),
    ],
    "ipsec": [
        (r"AUTHENTICATION_FAILED|XAuth .*fail|authentication .*failed|XAUTH.*FAIL",
         "Gateway rejected login: check username, password and PSK."),
        (r"NO_PROPOSAL_CHOSEN|no matching proposal|no acceptable proposal",
         "Gateway did not accept encryption proposals."),
        (r"retransmit .* of request|giving up after|establishing .* failed|timeout",
         "Gateway not responding: check connectivity and IKE settings."),
        (r"TS_UNACCEPTABLE|INVALID_ID_INFORMATION|no matching CHILD_SA config",
         "Gateway did not accept traffic selectors."),
    ],
    "kerio": [
        (r"fingerprint", "Server certificate fingerprint mismatch. Re-fetch and accept the fingerprint."),
        (r"wrong password|authentication failed|Login failed|Invalid user|Account .*disabled",
         "Kerio server rejected login or password."),
        (r"unable to resolve|Can'?t ?resolve", "Cannot resolve Kerio server address."),
        (r"connection closed by remote peer", "Server closed connection: check address and port."),
        (r"timed out|timeout|Connection refused|Unable to establish|network error|protocol version",
         "Cannot connect to Kerio server: check address and port (default 4090)."),
    ],
    "cisco": [
        (r"VPN client driver encountered an error|Unable to open tun|tun.*error",
         "Cisco AnyConnect driver error (check /dev/net/tun)."),
        (r"unauthorized connection mechanism|not authorized to connect|Connection attempt has failed due to.*unauthorized",
         "Gateway rejected connection method: check XML profile and certificates."),
        (r"Login failed|Authentication failed|Invalid username|User authentication failed|username or password",
         "Gateway rejected login: check username, password and OTP."),
        (r"No valid certificates|Certificate Validation|certificate.*(required|reject|fail|invalid|expired)|Cert.*fail",
         "Gateway requires client certificate or rejected it."),
        (r"Second Password|Passcode|one-time|(?:^|\n)\s*(?:Answer|Response)\s*:",
         "Gateway requested 2FA: enable OTP option and enter code."),
        (r"Unable to contact|Failed to connect|timed out|timeout|Could not connect|resolve|vpnagentd",
         "Cannot connect to gateway: check server address."),
    ],
}

e = html.escape


def load_clients():
    """Load all client configurations."""
    out = []
    for p in sorted(glob.glob(CLIENTS_GLOB)):
        with open(p, encoding="utf-8") as f:
            c = json.load(f)
        c["_path"] = p
        out.append(c)
    return out


def valid_login(user):
    """Validate login: printable Unicode, up to 128 characters."""
    return 0 < len(user) <= 128 and user.isprintable()


def saved_user(c):
    """Get saved login from client config."""
    return (c.get("user") or c.get("default_user") or "").strip()


def saved_group(c):
    """Get saved authentication group from client config."""
    driver = get_driver_for_client(c)
    if driver and hasattr(driver, "_cisco_conf"):
        return (driver._cisco_conf(c).get("group") or "").strip()
    return ((c.get("openconnect") or {}).get("authgroup") or "").strip()


def is_enabled(c):
    """Check if client is enabled."""
    return c.get("enabled", True) is not False


def is_managed(c):
    """Check if client was created via panel."""
    return c.get("managed") is True


def is_deletable(c):
    """Check if client can be deleted via panel."""
    driver = get_driver_for_client(c)
    if driver:
        return driver.is_deletable(c)
    return is_managed(c)


def auth_fields(c):
    """Get authentication fields for client."""
    return c.get("auth_fields") or ["user", "password"]


def needs_psk(c):
    """Check if client needs PSK."""
    return "psk" in auth_fields(c)


def needs_otp(c):
    """Check if client needs OTP."""
    return "otp" in auth_fields(c)


def needs_group(c):
    """Check if client needs authentication group."""
    driver = get_driver_for_client(c)
    if driver:
        return driver.needs_group(c)
    return c.get("type") in ("anyconnect", "cisco") or "openconnect" in c


def psk_file(c):
    """Get path to PSK file."""
    return os.path.join(CLIENTS_DIR, c["id"], "secret", "psk")


def psk_exists(c):
    """Check if PSK file exists."""
    r = subprocess.run(["sudo", "-n", "test", "-f", psk_file(c)], capture_output=True, timeout=10)
    return r.returncode == 0


def read_psk(c):
    """Read saved PSK (only in memory, not logged)."""
    r = subprocess.run(["sudo", "-n", "cat", psk_file(c)], capture_output=True, timeout=10)
    if r.returncode != 0:
        return ""
    return r.stdout.decode("utf-8", "replace").removesuffix("\n")


def write_psk(c, value):
    """Write PSK to secret/psk with restricted permissions, or delete if empty."""
    path = psk_file(c)
    if not value:
        subprocess.run(["sudo", "-n", "rm", "-f", path], capture_output=True, timeout=10)
        return ""
    
    directory = os.path.dirname(path)
    r = subprocess.run(["sudo", "-n", "mkdir", "-p", "-m", "700", directory],
                       capture_output=True, text=True, timeout=10)
    if r.returncode != 0:
        return "Could not create secret directory."
    subprocess.run(["sudo", "-n", "chmod", "700", directory], capture_output=True, timeout=10)
    
    fd, tmp = tempfile.mkstemp(prefix="kvn-psk-", dir="/dev/shm" if os.path.isdir("/dev/shm") else None)
    try:
        os.write(fd, value.encode("utf-8"))
        os.close(fd)
        fd = -1
        os.chmod(tmp, 0o600)
        r = subprocess.run(["sudo", "-n", "install", "-m", "600", "-o", "root", "-g", "root", tmp, path],
                           capture_output=True, text=True, timeout=10)
        if r.returncode != 0:
            return "Could not save PSK."
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            os.remove(tmp)
        except FileNotFoundError:
            pass
    return ""


def update_client_json(client, change):
    """Update client.json atomically."""
    path = client["_path"]
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    change(data)
    shutil.copy2(path, path + ".bak")
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    os.replace(tmp, path)


def suffixes(c):
    """Get DNS suffixes for client (domains + parent zones of static names)."""
    d = c.get("dns", {})
    out = list(d.get("domains", []))
    for name in d.get("static", {}):
        parent = name.split(".", 1)[1] if "." in name else name
        if parent not in out and not any(parent.endswith("." + x) for x in out):
            out.append(parent)
    return out


def save_dns(client, domains_text, static_text, servers_text=None):
    """Validate and save DNS configuration."""
    domains = []
    for line in domains_text.splitlines():
        x = line.strip().lower().strip(".")
        if not x:
            continue
        if not DOMAIN_RX.match(x):
            return f"Invalid domain: {x}"
        if x not in domains:
            domains.append(x)
    
    static = {}
    for line in static_text.splitlines():
        line = line.strip()
        if not line:
            continue
        name, sep, ip = [t.strip() for t in line.replace("->", "=").partition("=")]
        name = name.lower().strip(".")
        if not sep or not DOMAIN_RX.match(name) or not name.endswith(".kvn"):
            return f"Line '{line}': need 'name.kvn = IP', name must end with .kvn"
        try:
            if ipaddress.ip_address(ip).version != 4:
                raise ValueError
        except ValueError:
            return f"Line '{line}': invalid IP address"
        static[name] = ip
    
    if not domains and not static:
        return "Need at least one domain or static name"
    
    servers, err = parse_servers(servers_text or "")
    if err:
        return err
    
    def change(data):
        data.setdefault("dns", {})["domains"] = domains
        data["dns"]["static"] = static
        if servers_text is not None:
            data["dns"]["servers"] = servers
    
    update_client_json(client, change)
    return ""


def parse_servers(text):
    """Parse DNS server list."""
    out = []
    for x in re.split(r"[\s,;]+", text.strip()):
        if not x:
            continue
        try:
            if ipaddress.ip_address(x).version != 4:
                raise ValueError
        except ValueError:
            return [], f"Invalid DNS server: {x}"
        if x not in out:
            out.append(x)
    return out, ""


def free_pool(clients):
    """Get next free /16 pool from 100.64.0.0/10."""
    used = []
    for c in clients:
        try:
            used.append(ipaddress.ip_network((c.get("dns") or {}).get("pool", "")))
        except ValueError:
            pass
    for n in range(65, 128):
        net = ipaddress.ip_network(f"100.{n}.0.0/16")
        if not any(net.overlaps(u) for u in used):
            return str(net)
    return ""


def free_container_ip(clients):
    """Get next free container IP in Docker network (starting from .13)."""
    used = {c.get("container_ip") for c in clients}
    rc, out = run(["docker", "network", "inspect", "-f",
                   "{{range .Containers}}{{.IPv4Address}} {{end}}", DOCKER_NET])
    if rc == 0:
        used |= {x.split("/")[0] for x in out.split()}
    for x in range(13, 250):
        if f"192.168.213.{x}" not in used:
            return f"192.168.213.{x}"
    return ""


def run(cmd, timeout=20):
    """Run a command and return (returncode, combined output)."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout + p.stderr
    except subprocess.TimeoutExpired:
        return 124, "Command timed out"


def ctl(client, *args, stdin=None, timeout=20):
    """Run kvn-ctl command in client container."""
    try:
        p = subprocess.run(["docker", "exec", "-i", client["container"], "kvn-ctl", *args],
                           input=stdin, capture_output=True, text=True, encoding="utf-8", timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except subprocess.TimeoutExpired:
        return 124, "Command timed out"


def get_status(client):
    """Get tunnel status from container."""
    if not is_enabled(client):
        return {"state": "disabled"}
    rc, out = ctl(client, "status")
    try:
        return json.loads(out) if rc == 0 else {"state": "nocontainer"}
    except ValueError:
        return {"state": "nocontainer"}


def ensure_container(c):
    """Create and start container for panel-created client."""
    name = c["container"]
    rc, out = run(["docker", "inspect", "-f", "{{.State.Running}}", name], timeout=15)
    if rc == 0:
        if out.strip() == "true":
            return True, ""
        rc, out = run(["docker", "start", name], timeout=60)
        return rc == 0, out.strip()[-300:]
    
    driver = get_driver_for_client(c)
    if not driver:
        return False, f"Unknown client type: {c.get('type')}"
    
    spec = driver.container_spec(c)
    cmd = ["docker", "run", "-d", "--name", name, "--hostname", name,
           "--restart", "unless-stopped", "--network", DOCKER_NET, "--ip", c["container_ip"]]
    
    for cap in spec.get("cap_add", []):
        cmd.extend(["--cap-add", cap])
    for dev in spec.get("devices", []):
        cmd.extend(["--device", dev])
    for key, val in spec.get("sysctls", {}).items():
        cmd.extend(["--sysctl", f"{key}={val}"])
    for path, opts in spec.get("tmpfs", {}).items():
        cmd.extend(["--tmpfs", f"{path}:{opts}"])
    
    cmd.extend(["-v", f"{os.path.dirname(c['_path'])}:/kvn/client:ro",
                "--log-opt", "max-size=1m", "--log-opt", "max-file=3",
                "--label", "kvn.managed=1", "--label", f"kvn.client={c['id']}",
                spec["image"]])
    
    rc, out = run(cmd, timeout=120)
    if rc != 0 and re.search(r"Unable to find image|pull access denied|No such image", out):
        return False, f"Image {spec['image']} not built: run sudo bash {DATA_DIR}/install.sh"
    return rc == 0, out.strip()[-300:]


def set_enabled(client, value):
    """Enable or disable client."""
    update_client_json(client, lambda d: d.__setitem__("enabled", bool(value)))
    name = client["container"]
    
    if value and is_managed(client):
        ok, out = ensure_container(client)
        return ok, "enabled." if ok else "Could not start container: " + out
    
    if value:
        rc, out = run(["docker", "start", name], timeout=60)
        if rc != 0:
            rc, out = run(["docker", "compose", "-f", COMPOSE_FILE, "up", "-d", "--no-deps", client["id"]], timeout=180)
        return rc == 0, "enabled." if rc == 0 else "Could not start container: " + out.strip()[-300:]
    
    ctl(client, "disconnect", timeout=30)
    rc, out = run(["docker", "stop", "-t", "20", name], timeout=60)
    return rc == 0, "disabled: tunnel stopped." if rc == 0 else "Could not stop container: " + out.strip()[-300:]


def remove_from_compose(cid):
    """Remove client service from compose.yaml if present."""
    try:
        text = open(COMPOSE_FILE, encoding="utf-8").read()
    except OSError:
        return ""
    
    lines = text.splitlines(keepends=True)
    start = None
    for i, l in enumerate(lines):
        if re.match(rf"^  {re.escape(cid)}:\s*$", l):
            start = i
            break
    
    if start is None:
        return ""
    
    end = start + 1
    while end < len(lines):
        l = lines[end]
        if l.strip() and not l.startswith("    "):
            break
        end += 1
    while end > start + 1 and not lines[end - 1].strip():
        end -= 1
    
    new = lines[:start] + lines[end:]
    tmp = ""
    try:
        fd, tmp = tempfile.mkstemp(prefix="kvn-compose-", suffix=".yaml", dir="/tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("".join(new))
        r = subprocess.run(["docker", "compose", "-f", tmp, "config", "-q"],
                           capture_output=True, text=True, timeout=30, cwd=os.path.dirname(COMPOSE_FILE))
        if r.returncode != 0:
            raise RuntimeError("New compose.yaml validation failed: " + r.stderr.strip()[-200:])
        bak = COMPOSE_FILE + ".bak-" + time.strftime("%Y%m%d-%H%M%S")
        subprocess.run(["sudo", "-n", "cp", "-p", COMPOSE_FILE, bak], capture_output=True, timeout=10)
        subprocess.run(["sudo", "-n", "install", "-m", "644", "-o", "root", "-g", "root", tmp, COMPOSE_FILE],
                       capture_output=True, timeout=10)
    except Exception as ex:
        return f"Could not update compose.yaml: {ex}"
    finally:
        if tmp and os.path.exists(tmp):
            os.remove(tmp)
    return ""


def delete_client(client):
    """Delete panel-created client."""
    if not is_deletable(client):
        return "This client can only be deleted manually on the server"
    
    name = client["container"]
    err = remove_from_compose(client["id"])
    if err:
        return err + " (client and container NOT deleted)"
    
    ctl(client, "disconnect", timeout=30)
    rc, out = run(["docker", "rm", "-f", name], timeout=60)
    if rc != 0 and "No such container" not in out:
        return "Could not remove container: " + out.strip()[-300:]
    
    directory = os.path.dirname(client["_path"])
    dest = os.path.join(DELETED_DIR, f"{client['id']}-{time.strftime('%Y%m%d-%H%M%S')}")
    subprocess.run(["sudo", "-n", "mkdir", "-p", DELETED_DIR], capture_output=True, timeout=10)
    r = subprocess.run(["sudo", "-n", "mv", directory, dest], capture_output=True, text=True, timeout=10)
    if r.returncode != 0:
        return "Container removed, but could not move client directory: " + r.stderr.strip()[-200:]
    return ""


def kerio_passthrough(server, domains):
    """Generate passthrough list for server in client domains."""
    return [server] if not re.fullmatch(r"[\d.]+", server) and any(
        server == d or server.endswith("." + d) for d in domains) else []


def client_server(c):
    """Get VPN server address from client config."""
    driver = get_driver_for_client(c)
    if driver:
        return driver.get_server(c)
    return ""


def has_servers(c):
    """Check if client type supports DNS server configuration."""
    return c.get("type") in ("kerio", "ipsec", "cisco")


def uptime_text(client):
    """Get tunnel uptime as human-readable string."""
    f = "/run/kvn/oc.env" if client.get("type") == "anyconnect" else "/run/kvn/last.log"
    rc, out = run(["docker", "exec", client["container"], "stat", "-c", "%Y", f], timeout=10)
    try:
        sec = int(time.time() - int(out.strip()))
    except ValueError:
        return ""
    if sec < 60:
        return f"{max(sec, 0)}s"
    if sec < 3600:
        return f"{sec // 60}m"
    if sec < 86400:
        return f"{sec // 3600}h {sec % 3600 // 60}m"
    return f"{sec // 86400}d {sec % 86400 // 3600}h"


def explain(log, client):
    """Analyze connection log and return hint message."""
    ctype = client.get("type", "ipsec")
    if ctype not in ("anyconnect", "kerio", "cisco") and log.count("CPRQ(X_TYPE X_USER X_PWD)") >= 2:
        tail = "\n".join(log.splitlines()[-15:])
        return "Gateway rejected login or password (XAuth).", tail
    
    table = HINTS.get(ctype, HINTS["ipsec"])
    gw = client_server(client) or client.get("gateway") or "gateway"
    hints = [h.replace("{gw}", str(gw)) for rx, h in table if re.search(rx, log, re.I)]
    tail = "\n".join(log.splitlines()[-15:])
    return (hints[0] if hints else "Connection failed."), tail


def api_config():
    """Generate API config response for Windows tray client."""
    out = {
        "dns_server": HOST_IP if HOST_IP != "0.0.0.0" else "127.0.0.1",
        "fake_range": FAKE_RANGE,
        "gateway": HOST_IP if HOST_IP != "0.0.0.0" else "127.0.0.1",
        "panel": PANEL_URL,
        "generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "clients": [],
    }
    for c in load_clients():
        st = get_status(c)
        out["clients"].append({
            "id": c["id"],
            "title": c.get("title", c["id"]),
            "enabled": is_enabled(c),
            "state": st.get("state", "nocontainer"),
            "suffixes": suffixes(c) if c.get("dns", {}).get("pool") else [],
            "pool": c.get("dns", {}).get("pool", ""),
        })
    return out


def dns_map(cid):
    """Get DNS fake-IP map for client."""
    try:
        with open(DNS_MAP, encoding="utf-8") as f:
            return json.load(f).get("clients", {}).get(cid, {})
    except (OSError, ValueError):
        return {}


def table_rows(c):
    """Get DNS name mapping table rows."""
    static = {k.lower().strip("."): v for k, v in (c.get("dns", {}).get("static") or {}).items()}
    mp = dns_map(c["id"])
    names_by, fake_by = {}, {}
    
    for real, en in mp.items():
        fake_by[real] = en.get("fake") or ""
        names_by[real] = [n for n in (en.get("names") or [])
                         if (static[n] == real if n in static else not n.endswith(".kvn"))]
    
    for name, real in static.items():
        names_by.setdefault(real, [])
        if name not in names_by[real]:
            names_by[real].insert(0, name)
    
    rows = [(", ".join(names), fake_by.get(real) or "pending...", real)
            for real, names in names_by.items() if names]
    rows.sort(key=lambda r: (r[1], r[2]))
    return rows


def parse_post(headers, body):
    """Parse POST request body (urlencoded or multipart)."""
    ctype = headers.get("Content-Type") or ""
    if ctype.lower().startswith("multipart/form-data"):
        raw = f"Content-Type: {ctype}\r\nMIME-Version: 1.0\r\n\r\n".encode("latin-1", "replace") + body
        msg = BytesParser(policy=EMAIL_POLICY).parsebytes(raw)
        form, files = {}, {}
        if msg.is_multipart():
            for part in msg.iter_parts():
                name = part.get_param("name", header="content-disposition")
                if not name:
                    continue
                filename = part.get_filename()
                payload = part.get_payload(decode=True) or b""
                if filename is not None:
                    files[name] = (filename, payload)
                else:
                    form.setdefault(name, []).append(payload.decode("utf-8", "replace"))
        return form, files
    return (parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True) if body else {}), {}


def remember_connect_secrets(client, user, group, psk):
    """Save login credentials entered in connect dialog (not password)."""
    if user and not valid_login(user):
        return "Login contains invalid characters or exceeds 128 characters"
    
    def change(data):
        if user:
            data["user"] = user
        if needs_group(client) and group:
            driver = get_driver_for_client(client)
            if driver and driver.id == "cisco":
                data.setdefault("cisco", {})["group"] = group
            else:
                data.setdefault("openconnect", {})["authgroup"] = group
    
    if user or (needs_group(client) and group):
        update_client_json(client, change)
    
    if needs_psk(client) and psk:
        return write_psk(client, psk)
    return ""


def save_settings(client, form):
    """Save login settings."""
    user = form.get("user", [""])[0].strip()
    group = form.get("authgroup", [""])[0].strip()
    
    if user and not valid_login(user):
        return "Login contains invalid characters or exceeds 128 characters"
    
    def change(data):
        data["user"] = user
        if needs_group(client):
            driver = get_driver_for_client(client)
            if driver and driver.id == "cisco":
                data.setdefault("cisco", {})["group"] = group
            else:
                data.setdefault("openconnect", {})["authgroup"] = group
    
    update_client_json(client, change)
    
    if needs_psk(client):
        psk = form.get("psk", [""])[0]
        if psk == PSK_PLACEHOLDER:
            return ""
        return write_psk(client, psk)
    return ""


def create_client(form, files):
    """Create a new client using the appropriate driver."""
    clients = load_clients()
    cid = form.get("id", [""])[0].strip().lower()
    ctype = form.get("type", ["kerio"])[0]
    
    if not ID_RX.match(cid):
        return "", "Short name: 2-20 characters, lowercase letters, digits and hyphens, starting with letter"
    if any(c["id"] == cid for c in clients) or os.path.exists(os.path.join(CLIENTS_DIR, cid)):
        return "", f"Client '{cid}' already exists"
    
    driver = DriverRegistry.get(ctype)
    if not driver:
        return "", f"Unknown VPN type: {ctype}"
    
    data, err = driver.create_client(form, files, clients)
    if err or not data:
        return "", err or "Failed to create client"
    
    directory = os.path.join(CLIENTS_DIR, cid)
    r = subprocess.run(["sudo", "-n", "install", "-d", "-m", "755", "-o", str(os.getuid()), "-g", "root", directory],
                       capture_output=True, text=True, timeout=10)
    if r.returncode != 0:
        return "", "Could not create client directory: " + r.stderr.strip()[-200:]
    
    path = os.path.join(directory, "client.json")
    psk = data.pop("_psk", "")
    
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    
    client = dict(data, _path=path)
    
    err = save_dns(client, form.get("domains", [""])[0], form.get("static", [""])[0], form.get("servers", [""])[0])
    if err:
        shutil.rmtree(directory, ignore_errors=True)
        subprocess.run(["sudo", "-n", "rm", "-rf", directory], capture_output=True, timeout=10)
        return "", err
    
    server = driver.get_server(data)
    update_client_json(client, lambda d: d["dns"].__setitem__(
        "passthrough", kerio_passthrough(server, d["dns"]["domains"])))
    
    if psk:
        err = write_psk(client, psk)
        if err:
            return cid, "Client created, but PSK not saved: " + err
    
    post_err = driver.on_client_created(client)
    if post_err:
        return cid, "Client created, but: " + post_err
    
    ok, out = ensure_container(client)
    if not ok:
        return cid, "Client created, but container failed to start: " + out
    
    return cid, ""


CSS = """
*{box-sizing:border-box}
body{font-family:system-ui,-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;max-width:1000px;margin:20px auto;padding:0 16px;color:#1f2933;background:#f4f6f8}
h1{font-size:24px;margin:0 0 14px} h3{font-size:15px;margin:16px 0 6px}
.panel{background:#fff;border:1px solid #d9dee3;border-radius:10px;padding:12px 16px;margin:14px 0;box-shadow:0 1px 2px rgba(0,0,0,.04)}
table{border-collapse:collapse;width:100%;margin:6px 0}
td,th{border-bottom:1px solid #e6e9ec;padding:8px;text-align:left;font-size:14px;vertical-align:middle}
th{color:#52606d;font-weight:600;font-size:13px}
.badge{display:inline-block;padding:3px 11px;border-radius:12px;color:#fff;font-weight:600;font-size:13px;white-space:nowrap}
.ok{background:#2e7d32}.warn{background:#ef6c00}.off{background:#8a949e}.err{background:#c62828}
.muted{color:#6b7782;font-size:13px}
details.vpn{background:#fff;border:1px solid #d9dee3;border-radius:10px;margin:10px 0}
details.vpn>summary{cursor:pointer;padding:12px 16px;font-weight:600;font-size:16px;list-style:none}
details.vpn>summary::before{content:"▸ ";color:#6b7782} details.vpn[open]>summary::before{content:"▾ "}
details.vpn .body{padding:0 16px 14px}
details.sub{margin:8px 0} details.sub>summary{cursor:pointer;color:#3b5b8c;font-size:14px}
label{display:block;margin-top:8px;font-size:14px}
input,textarea{padding:7px;margin:3px 0;border:1px solid #c5ccd3;border-radius:6px;font-size:14px}
input:not([type=checkbox]){width:280px} input[type=checkbox]{width:auto;margin-right:6px} textarea{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:13px;width:100%;max-width:520px}
button{padding:7px 16px;border:1px solid #9aa5b1;border-radius:6px;background:#eef1f4;cursor:pointer;font-size:14px}
button:hover{background:#e1e6ea} button.primary{background:#2f6fd0;border-color:#2f6fd0;color:#fff}
button.primary:hover{background:#2a62b8}
fieldset.ft{border:0;margin:0;padding:0;min-width:0}
button:disabled{opacity:.5;cursor:default} button:disabled:hover{background:#eef1f4} button.primary:disabled:hover{background:#2f6fd0}
form{margin:0} form.inline{display:inline}
.flash{padding:10px 14px;border-radius:8px;margin:12px 0;white-space:pre-wrap}
.fok{background:#e3f4e6;border:1px solid #b5dfbb}.ferr{background:#fde8e8;border:1px solid #f1b5b5}
pre{font-size:12px;background:#f7f8fa;padding:8px;overflow:auto;border-radius:6px}
.switch{width:46px;height:24px;border-radius:12px;border:0;padding:0;position:relative;background:#aeb7bf;cursor:pointer}
.switch span{position:absolute;top:3px;left:3px;width:18px;height:18px;border-radius:50%;background:#fff;transition:left .15s}
.switch.on{background:#2e7d32} .switch.on span{left:25px}
button.danger{border-color:#c62828;color:#c62828;background:#fff} button.danger:hover{background:#fde8e8}
code.fp{font-size:13px;background:#f1f3f5;padding:2px 6px;border-radius:4px}
.note{background:#fff8e1;border:1px solid #f3dc9b;border-radius:8px;padding:8px 12px;margin:8px 0;font-size:14px}
select{padding:7px;margin:3px 0;border:1px solid #c5ccd3;border-radius:6px;font-size:14px}
tr.disabled td{color:#8a949e}
dialog.connect{border:1px solid #d9dee3;border-radius:10px;padding:18px 22px;max-width:400px;box-shadow:0 8px 28px rgba(0,0,0,.18)}
dialog.connect::backdrop{background:rgba(20,24,28,.4)}
dialog.connect h3{margin:0 0 8px}
dialog.connect menu{margin:14px 0 0;padding:0;display:flex;gap:8px}
"""

JS = """
function openConnect(id){var d=document.getElementById('connect-'+id);if(!d)return;
if(d.showModal)d.showModal();else d.setAttribute('open','');
var i=d.querySelector('input[name=password]');if(i)i.focus();}
function closeConnect(el){var d=el.closest('dialog');if(!d)return;if(d.close)d.close();else d.removeAttribute('open');}
var BADGE_JS={connected:['Connected','ok'],connecting:['Connecting...','warn'],disconnected:['Disconnected','off'],nocontainer:['Container not running','err'],disabled:['Disabled','off']};
function hubIcon(cfg){
  if(!cfg||!cfg.clients) return 'grey';
  var en=cfg.clients.filter(function(c){return c.enabled!==false;});
  if(!en.length) return 'grey';
  var on=en.filter(function(c){return c.state==='connected';});
  if(on.length===en.length) return 'green';
  if(on.length>0) return 'yellow';
  return 'red';
}
function setFavicon(state){
  var href='/favicon.svg?state='+(state||'grey');
  var link=document.querySelector('link[rel="icon"]');
  if(!link){link=document.createElement('link');link.rel='icon';link.type='image/svg+xml';document.head.appendChild(link);}
  if(!link.getAttribute('href')||link.getAttribute('href')!==href) link.setAttribute('href',href);
}
function refreshStatus(){
  fetch('/api/config',{cache:'no-store'}).then(function(r){if(!r.ok)throw new Error('http');return r.json();}).then(function(cfg){
    setFavicon(hubIcon(cfg));
    (cfg.clients||[]).forEach(function(c){
      var el=document.getElementById('badge-'+c.id);
      if(!el) return;
      var st=c.enabled===false?'disabled':(c.state||'nocontainer');
      var b=BADGE_JS[st]||BADGE_JS.nocontainer;
      el.className='badge '+b[1];
      el.textContent=b[0];
    });
  }).catch(function(){setFavicon('grey');});
}
setInterval(refreshStatus, 30000);
function addType(sel){
  if(!sel) return;
  document.querySelectorAll('fieldset.ft').forEach(function(f){
    var on=f.getAttribute('data-type')===sel.value; f.hidden=!on; f.disabled=!on;});
}
function fpNorm(v){var h=(v||'').replace(/[^0-9a-fA-F]/g,'').toUpperCase();
  if(h.length!==32) return '';
  return h.match(/.{2}/g).join(':');}
function fpCheck(id){
  var i=document.getElementById('fp-'+id), b=document.getElementById('fp-accept-'+id), t=document.getElementById('fp-hint-'+id);
  if(!i||!b||!t) return;
  var acc=i.getAttribute('data-accepted')||'', n=fpNorm(i.value), info=t.querySelector('.fpinfo');
  info=info?info.outerHTML:'';
  if(!i.value.trim()){b.disabled=true;t.className='note';t.innerHTML=acc?'Field empty: accepted fingerprint unchanged.':'Fingerprint not accepted.';return;}
  if(!n){b.disabled=true;t.className='note';t.textContent='Fingerprint must be 16 hex pairs (MD5), e.g., 4A:5E:...';return;}
  if(!acc){b.disabled=false;t.className='note';t.innerHTML='Fingerprint not yet accepted - verify and click Accept.'+info;return;}
  if(n===acc){b.disabled=true;t.className='muted';t.innerHTML='Matches accepted fingerprint.'+info;return;}
  b.disabled=false;t.className='note';t.innerHTML='<b>Fingerprint differs from accepted</b> - verify and click Accept.'+info;
}
"""

BADGE = {
    "connected": ("Connected", "ok"),
    "connecting": ("Connecting...", "warn"),
    "disconnected": ("Disconnected", "off"),
    "nocontainer": ("Container not running", "err"),
    "disabled": ("Disabled", "off"),
}

ICON_COLORS = {"green": "#2EA043", "yellow": "#F0B414", "red": "#CD3232", "grey": "#8C8C8C"}


def icon_state(clients=None, statuses=None):
    """Get icon color based on VPN states."""
    if clients is None:
        clients = load_clients()
        statuses = {c["id"]: get_status(c) for c in clients}
    enabled = [c for c in clients if is_enabled(c)]
    if not enabled:
        return "grey"
    on = sum(1 for c in enabled if (statuses or {}).get(c["id"], {}).get("state") == "connected")
    if on == len(enabled):
        return "green"
    if on > 0:
        return "yellow"
    return "red"


def favicon_svg(state):
    """Generate favicon SVG."""
    color = ICON_COLORS.get(state, ICON_COLORS["grey"])
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16">'
            f'<circle cx="8" cy="8" r="6.5" fill="{color}" stroke="#000" stroke-opacity=".35" stroke-width="1"/>'
            f'<text x="8" y="11.2" text-anchor="middle" font-family="Arial,sans-serif" font-size="8" font-weight="700" fill="#fff">K</text>'
            f'</svg>')


FIELDS = {"user": ("Login", "text"), "password": ("Password", "password"),
          "psk": ("Pre-Shared Key", "password"), "otp": ("2FA / OTP Code", "text")}


def overview_row(c, st, err):
    """Render summary table row."""
    cid = e(c["id"])
    enabled = is_enabled(c)
    state = st.get("state", "nocontainer")
    name, cls = BADGE.get(state, BADGE["nocontainer"])
    
    if not enabled:
        info = "Disabled"
    elif state == "connected":
        up = uptime_text(c)
        info = ("up " + up) if up else "connected"
        if st.get("vip"):
            info += ", IP " + st["vip"]
    elif err:
        info = "last error: " + err
    else:
        info = "—"
    
    confirm = "" if not enabled else (
        f' onsubmit="return confirm(\'Disable {e(c.get("title", ""))}? Tunnel will be disconnected.\')"')
    switch = (f'<form method="post" action="/enable/{cid}"{confirm}>'
              f'<input type="hidden" name="value" value="{"off" if enabled else "on"}">'
              f'<button class="switch{" on" if enabled else ""}" title="{"Disable" if enabled else "Enable"}" '
              f'aria-label="Enabled"><span></span></button></form>')
    
    if not enabled:
        action = '<span class="muted">—</span>'
    elif state in ("connected", "connecting"):
        action = f'<form method="post" action="/disconnect/{cid}"><button>Disconnect</button></form>'
    elif state == "disconnected":
        action = f'<button class="primary" type="button" onclick="openConnect(\'{cid}\')">Connect...</button>'
    else:
        action = '<span class="muted">container not running</span>'
    
    return (f'<tr class="{"" if enabled else "disabled"}"><td><b>{e(c.get("title", c["id"]))}</b>'
            f'<div class="muted">{e(c.get("vpn", ""))}</div></td><td>{switch}</td>'
            f'<td><span class="badge {cls}" id="badge-{cid}">{name}</span></td><td class="muted">{e(info)}</td><td>{action}</td></tr>')


def settings_form(c):
    """Render basic settings form."""
    cid = e(c["id"])
    h = [
        '<h3>Saved Login Settings</h3>',
        f'<form method="post" action="/settings/{cid}" autocomplete="off">',
        f'<label>Login<br><input name="user" value="{e(saved_user(c))}" placeholder="login"></label>',
    ]
    if needs_group(c):
        h.append(f'<label>Group<br><input name="authgroup" value="{e(saved_group(c))}" placeholder="e.g., Corp_VPN"></label>')
    if needs_psk(c):
        shown = PSK_PLACEHOLDER if psk_exists(c) else ""
        h.append(f'<label>Pre-Shared Key<br><input name="psk" type="password" value="{shown}" autocomplete="new-password"></label>')
        if shown:
            h.append('<div class="muted">Stars indicate saved key. Enter new to replace, clear to remove.</div>')
        else:
            h.append('<div class="muted">Not saved. Can be entered here or at connect time.</div>')
    h.append('<button class="primary">Save</button>')
    h.append('<div class="muted">Password is not saved - enter at connect time.</div></form>')
    return "\n".join(h)


def delete_form(c):
    """Render delete button."""
    cid, title = e(c["id"]), e(c.get("title", c["id"]).replace("'", "").replace("\\", ""))
    return (f'<h3>Delete</h3><form method="post" action="/delete/{cid}" onsubmit="return confirm(\'Delete client '
            f'{title}? Tunnel will be disconnected, container removed, settings moved to {DELETED_DIR}.\')">'
            f'<button class="danger">Delete Client</button></form>')


def add_client_block(open_it, form_values):
    """Render 'Add Client' form."""
    from drivers.ipsec import IpsecDriver
    
    fv = dict(IpsecDriver()._default_form_values(), **form_values)
    v = lambda k, d="": e(fv.get(k, d))
    nxt = free_pool(load_clients()) or "—"
    typ = fv.get("type", "kerio")
    sel = lambda t: " selected" if typ == t else ""
    
    driver_fields = []
    for driver in all_drivers():
        if driver.id not in ("anyconnect",):
            driver_fields.append(driver.render_add_form_fields(form_values))
    
    return f'''<details class="vpn" id="vpn-new"{" open" if open_it else ""}><summary>Add Client</summary><div class="body">
<form method="post" action="/add" enctype="multipart/form-data" autocomplete="off">
<label>VPN Type<br><select name="type" id="add-type" onchange="addType(this)">
<option value="kerio"{sel("kerio")}>Kerio Control VPN</option>
<option value="ipsec"{sel("ipsec")}>IPsec VPN (FortiGate: PSK + XAuth)</option>
<option value="cisco"{sel("cisco")}>Cisco AnyConnect (IKEv2)</option></select></label>
<div class="muted">OpenConnect clients must be configured manually on the server.</div>
<label>Short Name (letters, digits, hyphens; used for container name)<br>
<input name="id" value="{v("id")}" placeholder="e.g., acme" required pattern="[a-z][a-z0-9-]{{1,19}}"></label>
<label>Display Name<br><input name="title" value="{v("title")}" placeholder="e.g., ACME Corp" required></label>
<label>VPN Server / Gateway<br><input name="server" value="{v("server")}" placeholder="vpn.example.com or IP" required></label>
{chr(10).join(driver_fields)}
<label>Login<br><input name="user" value="{v("user")}" placeholder="login (can enter later)"></label>
<label>Client Domains (one per line; all subdomains route through VPN)<br><textarea name="domains" rows="3">{v("domains")}</textarea></label>
<label>Static Names: <code>name.kvn = IP</code> for servers without DNS<br><textarea name="static" rows="3">{v("static")}</textarea></label>
<label>DNS Servers inside tunnel (optional; if empty, uses gateway-provided)<br><input name="servers" value="{v("servers")}" placeholder="e.g., 10.0.0.1"></label>
<button class="primary">Create</button>
<div class="muted">Address range ({e(nxt)}) and container IP are assigned automatically.
After creating: Kerio clients need fingerprint acceptance, IPsec/Cisco clients can connect immediately.</div>
</form></div></details>
<script>addType(document.getElementById('add-type'))</script>'''


def connect_dialog(c):
    """Render connect dialog."""
    cid = e(c["id"])
    user, group, has_psk = saved_user(c), saved_group(c), needs_psk(c) and psk_exists(c)
    hints = []
    if user:
        hints.append("login: " + e(user))
    if group:
        hints.append("group: " + e(group))
    if has_psk:
        hints.append("PSK saved")
    
    h = [
        f'<dialog class="connect" id="connect-{cid}">',
        f'<form method="post" action="/connect/{cid}" autocomplete="off">',
        f'<h3>Connect: {e(c.get("title", c["id"]))}</h3>',
    ]
    if hints:
        h.append(f'<p class="muted">{" · ".join(hints)}</p>')
    
    show_login = not user
    show_group = needs_group(c) and not group
    show_psk = needs_psk(c) and not has_psk
    
    if show_login:
        h.append('<label>Login<br><input name="user" required></label>')
    if show_group:
        h.append('<label>Group<br><input name="authgroup" placeholder="e.g., Corp_VPN"></label>')
    if show_psk:
        h.append('<label>Pre-Shared Key<br><input name="psk" type="password" required autocomplete="new-password"></label>')
    h.append('<label>Password<br><input name="password" type="password" required autocomplete="current-password"></label>')
    if needs_otp(c):
        h.append('<label>2FA / OTP Code<br><input name="otp" type="text" inputmode="numeric" required autocomplete="one-time-code" placeholder="one-time code"></label>')
    if show_login or show_group or show_psk:
        h.append('<label><input type="checkbox" name="remember" value="1" checked> Remember login and PSK</label>'
                 '<div class="muted">Password is not saved.</div>')
    h.append('<menu><button class="primary">Connect</button>'
             '<button type="button" onclick="closeConnect(this)">Cancel</button></menu>')
    h.append('</form></dialog>')
    return "\n".join(h)


def details_block(c, st, open_it, pending_data=None):
    """Render client details block."""
    cid = e(c["id"])
    driver = get_driver_for_client(c)
    
    h = [
        f'<details class="vpn" id="vpn-{cid}"{" open" if open_it else ""}>',
        f'<summary>{e(c.get("title", c["id"]))}</summary><div class="body">',
        f'<div class="muted">{e(c.get("vpn", ""))}, gateway {e(c.get("gateway", ""))}</div>',
    ]
    
    if driver:
        h.append(driver.render_settings_form(c, pending_data))
    else:
        h.append(settings_form(c))
    
    if st.get("nets"):
        h.append(f'<details class="sub"><summary>Networks through tunnel ({len(st["nets"])})</summary>'
                 f'<div class="muted">{e(", ".join(st["nets"]))}</div></details>')
    
    dom = c.get("dns", {})
    if dom.get("pool"):
        h.append(f'<h3>DNS Names (Fake IP)</h3><div class="muted">Domains: '
                 f'{e(", ".join(dom.get("domains", [])))}; range {e(dom["pool"])}</div>')
        rows = table_rows(c)
        h.append("<table><tr><th>Name</th><th>Fake IP</th><th>Real IP</th></tr>")
        for names, fake, real in rows:
            h.append(f'<tr><td>{e(names)}</td><td>{e(fake)}</td><td>{e(real)}</td></tr>')
        if not rows:
            h.append('<tr><td colspan=3 class="muted">empty</td></tr>')
        h.append("</table>")
        
        static_txt = "\n".join(f"{k} = {v}" for k, v in dom.get("static", {}).items())
        servers_field = ("" if not has_servers(c) else
                         '<label>DNS Servers inside tunnel (optional; if empty, uses gateway-provided)<br>'
                         f'<input name="servers" value="{e(" ".join(dom.get("servers", [])))}" placeholder="e.g., 10.0.0.1"></label>')
        
        h.append(f'''<details class="sub"><summary>Edit Domains and Static Names</summary>
<form method="post" action="/dns/{cid}">
<label>Client Domains (one per line; all subdomains route through VPN)<br>
<textarea name="domains" rows="4">{e(chr(10).join(dom.get("domains", [])))}</textarea></label>
<label>Static Names: <code>name.kvn = IP</code><br>
<textarea name="static" rows="4">{e(static_txt)}</textarea></label>{servers_field}
<button class="primary">Save</button>
<div class="muted">Saved to client.json. kvn-dns picks up changes automatically.</div></form></details>''')
    
    if is_deletable(c):
        h.append(delete_form(c))
    h.append("</div></details>")
    return "\n".join(h)


def render_page(flash, open_id, errors, pending_fp):
    """Render main page."""
    clients = load_clients()
    stats = {c["id"]: get_status(c) for c in clients}
    icon = icon_state(clients, stats)
    
    body = [
        f'<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">',
        f'<title>KVN-HUB Panel</title>',
        f'<link rel=icon type=image/svg+xml href="/favicon.svg?state={icon}">',
        f'<style>{CSS}</style><script>{JS}</script>',
        '<h1>KVN-HUB Panel</h1>',
    ]
    
    if flash:
        ok, msg, log = flash
        body.append(f'<div class="flash {"fok" if ok else "ferr"}">{e(msg)}</div>')
        if log:
            body.append(f'<details class="sub"><summary>Details (log)</summary><pre>{e(log)}</pre></details>')
    
    body.append('<div class="panel"><table><tr><th>VPN</th><th>Enabled</th><th>Status</th><th>Details</th><th></th></tr>')
    for c in clients:
        body.append(overview_row(c, stats[c["id"]], errors.get(c["id"], "")))
    body.append("</table></div>")
    
    for c in clients:
        if is_enabled(c):
            body.append(details_block(c, stats[c["id"]], c["id"] == open_id, pending_fp.get(c["id"])))
            if stats[c["id"]].get("state") == "disconnected":
                body.append(connect_dialog(c))
        elif is_deletable(c):
            body.append(f'<details class="vpn" id="vpn-{e(c["id"])}"><summary>{e(c.get("title", c["id"]))} (disabled)</summary>'
                        f'<div class="body"><div class="muted">Enable to edit settings.</div>{delete_form(c)}</div></details>')
    
    body.append(add_client_block(open_id == "new", Handler._add_form))
    return "\n".join(body).encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    """HTTP request handler."""
    
    _flash = None
    _open = None
    _last_user = {}
    _errors = {}
    _pending_fp = {}
    _add_form = {}
    
    def log_message(self, fmt, *args):
        super().log_message(fmt, *args)
    
    def _redirect(self):
        self.send_response(303)
        self.send_header("Location", "/")
        self.end_headers()
    
    def do_GET(self):
        path, _, qs = self.path.partition("?")
        
        if path == "/api/config":
            data = json.dumps(api_config(), ensure_ascii=False, indent=1).encode("utf-8")
            ctype = "application/json; charset=utf-8"
        elif path in ("/favicon.svg", "/favicon.ico"):
            state = (parse_qs(qs).get("state") or [""])[0]
            if state not in ICON_COLORS:
                state = icon_state()
            data = favicon_svg(state).encode("utf-8")
            ctype = "image/svg+xml; charset=utf-8"
        elif path == "/":
            flash, open_id = Handler._flash, Handler._open
            Handler._flash = Handler._open = None
            data = render_page(flash, open_id, Handler._errors, Handler._pending_fp)
            Handler._add_form = {}
            ctype = "text/html; charset=utf-8"
        else:
            return self._redirect()
        
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_POST_BYTES:
            Handler._flash = (False, "Request too large (max 2 MB).", "")
            return self._redirect()
        
        raw_body = self.rfile.read(n) if n > 0 else b""
        
        if self.path == "/add":
            form, files = parse_post(self.headers, raw_body)
            cid, err = create_client(form, files)
            
            if err and not cid:
                keys = ("type", "id", "title", "server", "port", "user", "domains", "static", "servers",
                        "description", "ike_version", "mode", "p1_pairs", "p1_rekey", "p2_pairs", "p2_rekey",
                        "p2_pfs", "local_id", "nat_t", "dpd", "remote_ts", "cisco_group", "cisco_otp")
                Handler._add_form = {k: form.get(k, [""])[0] for k in keys if k in form}
                Handler._add_form["p1_dh"] = ",".join(form.get("p1_dh", []))
                Handler._add_form["p2_dh"] = ",".join(form.get("p2_dh", []))
                Handler._open = "new"
            else:
                Handler._open = cid
            
            typ = form.get("type", ["kerio"])[0]
            done = ("Fetch and accept server fingerprint, then click Connect." if typ == "kerio" else "Click Connect to establish tunnel.")
            Handler._flash = (not err, err or f"Client '{cid}' created. {done}", "")
            return self._redirect()
        
        m = re.fullmatch(r"/(connect|disconnect|dns|enable|settings|kerio|kerio-fp|kerio-fp-accept|ipsec|cisco|delete)/([a-z0-9-]+)", self.path)
        client = None
        if m:
            client = next((c for c in load_clients() if c["id"] == m.group(2)), None)
        if not client:
            return self._redirect()
        
        form, files = parse_post(self.headers, raw_body)
        title, action, cid = client.get("title", client["id"]), m.group(1), client["id"]
        
        if action == "enable":
            on = form.get("value", [""])[0] == "on"
            ok, msg = set_enabled(client, on)
            Handler._errors.pop(cid, None)
            Handler._flash = (ok, f"{title}: {msg}" if not ok else f"{title}: {'enabled.' if on else 'disabled, tunnel stopped.'}", "")
            Handler._open = cid if on else None
            return self._redirect()
        
        if action == "delete":
            err = delete_client(client)
            Handler._errors.pop(cid, None)
            Handler._pending_fp.pop(cid, None)
            Handler._flash = (not err, f"{title}: " + (err or f"deleted (settings moved to {DELETED_DIR})."), "")
            return self._redirect()
        
        if not is_enabled(client):
            Handler._flash = (False, f"{title}: VPN is disabled. Enable it first.", "")
            return self._redirect()
        
        driver = get_driver_for_client(client)
        
        if action in ("kerio-fp", "kerio-fp-accept") and driver and driver.id == "kerio":
            ok, msg = driver.handle_action(client, action, form)
            if action == "kerio-fp" and ok and msg.startswith("fetched:"):
                parts = msg.split(":", 2)
                Handler._pending_fp[cid] = {
                    "server": driver._kerio_conf(client).get("server"),
                    "port": int(driver._kerio_conf(client).get("port") or 4090),
                    "fp": parts[1],
                    "info": parts[2] if len(parts) > 2 else "",
                }
                Handler._flash = (True, f"{title}: Fingerprint {parts[1]} fetched. Verify and click Accept.", "")
            else:
                if ok:
                    Handler._pending_fp.pop(cid, None)
                Handler._flash = (ok, f"{title}: {msg}", "")
            Handler._open = cid
            return self._redirect()
        
        if action == "kerio" and driver and driver.id == "kerio":
            err = driver.save_settings(client, form, files)
            Handler._flash = (not err, f"{title}: " + (err or "Kerio settings saved."), "")
            Handler._open = cid
            return self._redirect()
        
        if action == "ipsec" and driver and driver.id == "ipsec":
            err = driver.save_settings(client, form, files)
            form.clear()
            Handler._flash = (not err, f"{title}: " + (err or "IPsec settings saved (apply on next connect)."), "")
            Handler._open = cid
            return self._redirect()
        
        if action == "cisco" and driver and driver.id == "cisco":
            err = driver.save_settings(client, form, files)
            form.clear()
            files.clear()
            Handler._flash = (not err, f"{title}: " + (err or "Cisco AnyConnect settings saved."), "")
            Handler._open = cid
            return self._redirect()
        
        if action == "settings":
            err = save_settings(client, form)
            form.clear()
            Handler._flash = (not err, f"{title}: " + (err or "login settings saved."), "")
            Handler._open = cid
        elif action == "dns":
            err = save_dns(client, form.get("domains", [""])[0], form.get("static", [""])[0],
                           form["servers"][0] if "servers" in form and has_servers(client) else None)
            if not err and has_servers(client):
                c2 = next((x for x in load_clients() if x["id"] == cid), client)
                update_client_json(c2, lambda d: d["dns"].__setitem__(
                    "passthrough", kerio_passthrough(client_server(c2), d["dns"].get("domains", []))))
            Handler._flash = (not err, f"{title}: " + (err or "domains and names saved."), "")
            Handler._open = cid
        elif action == "connect":
            user = form.get("user", [""])[0].strip() or saved_user(client)
            group = form.get("authgroup", [""])[0].strip() or saved_group(client)
            password = form.get("password", [""])[0]
            otp = form.get("otp", [""])[0].strip()
            psk = form.get("psk", [""])[0] or (read_psk(client) if needs_psk(client) else "")
            remember = form.get("remember", [""])[0] in ("1", "on", "true")
            form.clear()
            
            if not user:
                Handler._flash = (False, f"{title}: Save login in settings or enter in connect dialog.", "")
                return self._redirect()
            if not password:
                Handler._flash = (False, f"{title}: Enter password.", "")
                return self._redirect()
            if needs_psk(client) and not psk:
                Handler._flash = (False, f"{title}: Save PSK in settings or enter in connect dialog.", "")
                return self._redirect()
            if needs_otp(client) and not otp:
                Handler._flash = (False, f"{title}: Enter 2FA / OTP code.", "")
                return self._redirect()
            
            if remember:
                err = remember_connect_secrets(client, user, group, psk if needs_psk(client) else "")
                if err:
                    Handler._flash = (False, f"{title}: {err}", "")
                    return self._redirect()
            
            Handler._last_user[cid] = user
            extra = [psk] if needs_psk(client) else ([otp] if needs_otp(client) else [])
            secret_input = "\n".join([user, password] + extra + [""])
            del password, psk, otp, extra
            
            rc, out = ctl(client, "connect", stdin=secret_input, timeout=90)
            del secret_input
            
            if rc == 0:
                Handler._errors.pop(cid, None)
                Handler._flash = (True, f"{title}: connected.", "")
            elif rc == 2:
                Handler._errors[cid] = out
                Handler._flash = (False, f"{title}: {out}", "")
            else:
                hint, tail = explain(out, client)
                Handler._errors[cid] = hint
                Handler._flash = (False, f"{title}: {hint}", tail)
        else:
            rc, out = ctl(client, "disconnect", timeout=30)
            Handler._flash = (rc == 0, f"{title}: " + ("disconnected." if rc == 0 else "disconnect error."), "" if rc == 0 else out)
        
        self._redirect()


if __name__ == "__main__":
    if sys.argv[1:] == ["--ensure-containers"]:
        for c in load_clients():
            if is_managed(c) and is_enabled(c):
                ok, out = ensure_container(c)
                print(f"{c['id']}: {'ok' if ok else 'ERROR ' + out}")
        sys.exit(0)
    
    print(f"KVN-HUB Panel listening on {LISTEN[0]}:{LISTEN[1]}")
    ThreadingHTTPServer(LISTEN, Handler).serve_forever()
