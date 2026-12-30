#!/usr/bin/env python3
"""kvn-dns — DNS server with fake IP addresses for VPN clients.

Each VPN client gets its own non-overlapping address range from 100.64.0.0/10.
This avoids routing conflicts when different clients have overlapping internal networks.

How it works:
1. PC queries a name, e.g., wiki.example.corp
2. If the name belongs to a client's domains (dns.domains in client.json), kvn-dns
   queries the client's DNS server INSIDE the container (through the tunnel)
   and gets the real address, e.g., 10.0.0.17.
3. The real address is mapped to a unique fake address from the client's pool,
   e.g., 100.66.0.1. The mapping is stored in /var/lib/kvn/dns-map.json.
4. In the container, iptables DNAT rules forward traffic from the fake address
   to the real address (through the tunnel), with SNAT to the tunnel IP.
5. We respond to the PC with the fake address. Route 100.64.0.0/10 -> kvn-hub,
   and route for the client's pool -> client container.

All other names are forwarded to the upstream DNS (configured in kvn-dns.json).
Exception: if a client's tunnel is down, names from its domains get SERVFAIL,
not the public answer (prevents Windows from caching the public IP).

Static names for servers without DNS (e.g., trm01.acme.kvn) are configured in
client.json, field dns.static.

Standard library only. Runs as root (port 53, iptables, container namespaces).
Service: kvn-dns.service.
"""
import glob
import ipaddress
import json
import os
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time

CONF_FILE = "/opt/kvn/dns/kvn-dns.json"
CLIENTS_GLOB = "/opt/kvn/clients/*/client.json"
STATE_FILE = "/var/lib/kvn/dns-map.json"
FAKE_NET = ipaddress.ip_network("100.64.0.0/10")
TTL = 60

conf = {"listen": "0.0.0.0", "upstream": "8.8.8.8"}
if os.path.exists(CONF_FILE):
    conf.update(json.load(open(CONF_FILE, encoding="utf-8")))

STATE_LOCK = threading.RLock()
NS_LOCK = threading.Lock()
SELF_NS = os.open("/proc/self/ns/net", os.O_RDONLY)


def log(*a):
    print(*a, flush=True)


def run(cmd, inp=None, timeout=15):
    p = subprocess.run(cmd, input=inp, capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout + p.stderr


state = {"version": 1, "clients": {}}
if os.path.exists(STATE_FILE):
    try:
        state = json.load(open(STATE_FILE, encoding="utf-8"))
    except ValueError:
        log("Could not read", STATE_FILE, "- starting with empty map")


def save_state():
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=1, sort_keys=True)
    os.chmod(tmp, 0o644)
    os.replace(tmp, STATE_FILE)


class Client:
    def __init__(self, c):
        d = c.get("dns", {})
        self.id = c["id"]
        self.title = c.get("title", c["id"])
        self.container = c["container"]
        self.container_ip = c["container_ip"]
        self.enabled = c.get("enabled", True) is not False
        self.domains = [x.lower().strip(".") for x in d.get("domains", [])]
        self.pool = ipaddress.ip_network(d["pool"])
        self.static = {k.lower().strip("."): v for k, v in d.get("static", {}).items()}
        self.passthrough = {x.lower().strip(".") for x in d.get("passthrough", [])}
        self.servers = d.get("servers", [])
        self.map_nets = [ipaddress.ip_network(x) for x in d.get("map_nets", [])]
        self.lock = threading.Lock()
        self._st, self._st_time = {}, 0
        self.applied = None

    def status(self, max_age=5):
        """Tunnel status (kvn-ctl status in container), cached for 5 seconds."""
        if time.time() - self._st_time > max_age:
            try:
                rc, out = run(["docker", "exec", self.container, "kvn-ctl", "status"], timeout=10)
                self._st = json.loads(out) if rc == 0 else {"state": "nocontainer"}
            except (ValueError, subprocess.TimeoutExpired):
                self._st = {"state": "nocontainer"}
            self._st_time = time.time()
        return self._st

    def pid(self):
        rc, out = run(["docker", "inspect", "-f", "{{.State.Running}} {{.State.Pid}}", self.container], timeout=10)
        parts = out.split()
        return int(parts[1]) if rc == 0 and parts[0] == "true" and parts[1] != "0" else None

    def should_map(self, ip):
        """Which addresses to fake: private addresses and tunnel networks.
        Public addresses are returned as-is (accessible without VPN)."""
        a = ipaddress.ip_address(ip)
        if self.map_nets:
            return any(a in n for n in self.map_nets)
        if a in FAKE_NET or a.is_loopback or a.is_unspecified:
            return False
        nets = [ipaddress.ip_network(n.split()[0], strict=False) for n in self.status().get("nets", [])]
        return a.is_private or any(a in n for n in nets)


clients = {}
_mtimes = {}
_mtime_check = 0


def reload_if_changed():
    """Reload client.json if changed (checked at most once per second)."""
    global _mtimes, _mtime_check
    if time.time() - _mtime_check < 1:
        return
    _mtime_check = time.time()
    now = {p: os.stat(p).st_mtime for p in glob.glob(CLIENTS_GLOB)}
    if now != _mtimes:
        load_clients()
        log("client.json changed - reloaded")
        apply_host()
        for c in clients.values():
            sync_static(c)


def load_clients():
    global clients, _mtimes
    _mtimes = {p: os.stat(p).st_mtime for p in glob.glob(CLIENTS_GLOB)}
    new = {}
    for p in sorted(glob.glob(CLIENTS_GLOB)):
        c = json.load(open(p, encoding="utf-8"))
        if c.get("dns", {}).get("pool"):
            new[c["id"]] = clients.get(c["id"]) or Client(c)
            if clients.get(c["id"]):
                fresh = Client(c)
                fresh.applied = clients[c["id"]].applied
                new[c["id"]] = fresh
    clients = new


def find_client(name):
    """Find client for a name (longest domain match)."""
    best, best_len = None, -1
    for c in clients.values():
        if not c.enabled:
            continue
        if name in c.static:
            return c
        for d in c.domains:
            if (name == d or name.endswith("." + d)) and len(d) > best_len:
                best, best_len = c, len(d)
    return best


def fake_for(c, real, name):
    """Get persistent fake address for a real address. Creates new mapping if needed."""
    with STATE_LOCK:
        table = state["clients"].setdefault(c.id, {})
        e = table.get(real)
        if e and ipaddress.ip_address(e["fake"]) in c.pool:
            if name and name not in e["names"]:
                e["names"].append(name)
                save_state()
            return e["fake"], False
        used = {x["fake"] for x in table.values()}
        for ip in c.pool.hosts():
            s = str(ip)
            if s in used or s.endswith(".0") or s.endswith(".255"):
                continue
            table[real] = {"fake": s, "names": [name] if name else [], "since": time.strftime("%Y-%m-%d %H:%M:%S")}
            save_state()
            log(f"{c.id}: {name or '-'} {real} -> {s}")
            return s, True
        raise RuntimeError(f"{c.id}: address pool exhausted in {c.pool}")


def sync_static(c):
    """Assign fake addresses to all static names from client.json."""
    if not c.enabled:
        return
    static = dict(c.static)
    with STATE_LOCK:
        table = state["clients"].setdefault(c.id, {})
        changed = False
        static_names = set(static)
        
        stale = {}
        for real, e in list(table.items()):
            names = list(e.get("names") or [])
            kept, removed_moved = [], []
            for n in names:
                if n in static_names:
                    if static[n] == real:
                        kept.append(n)
                    else:
                        removed_moved.append(n)
                elif n.endswith(".kvn"):
                    pass
                else:
                    kept.append(n)
            if kept != names:
                e["names"] = kept
                changed = True
            for n in removed_moved:
                if not kept and not any(v == real for v in static.values()):
                    stale.setdefault(n, []).append(real)
        
        for name, real in static.items():
            donors = [d for d in stale.get(name, []) if d in table and not table[d].get("names")]
            if real in table:
                e = table[real]
                if name not in e["names"]:
                    e["names"].append(name)
                    changed = True
                if donors and e["names"] == [name]:
                    old = table.pop(donors[0])
                    log(f"{c.id}: {name}: fake address {e['fake']} replaced with {old['fake']}, points to {real}")
                    e["fake"] = old["fake"]
                    e["since"] = old.get("since", e.get("since"))
                    changed = True
                    for d in donors[1:]:
                        table.pop(d, None)
                elif donors:
                    for d in donors:
                        if not table[d].get("names"):
                            table.pop(d)
                            changed = True
                continue
            if donors:
                old = table.pop(donors[0])
                table[real] = {"fake": old["fake"], "names": [name], "since": old.get("since")}
                log(f"{c.id}: {name}: IP changed {donors[0]} -> {real}, fake address {old['fake']} preserved")
                changed = True
                for d in donors[1:]:
                    table.pop(d, None)
            else:
                fake_for(c, real, name)
        
        static_reals = set(static.values())
        for real in [r for r, e in table.items() if not e.get("names") and r not in static_reals]:
            log(f"{c.id}: removed mapping {real} -> {table[real]['fake']}")
            del table[real]
            changed = True
        
        if changed:
            save_state()
    apply_client(c, force=True)


def reverse(fake):
    with STATE_LOCK:
        for cid, table in state["clients"].items():
            for real, e in table.items():
                if e["fake"] == fake:
                    return cid, real, e
    return None, None, None


def nsrun(pid, cmd, inp=None):
    """Run command in container network namespace."""
    return run(["nsenter", f"--net=/proc/{pid}/ns/net"] + cmd, inp=inp)


def apply_client(c, force=False):
    """Apply iptables rules in client container for fake IP -> real IP translation."""
    with c.lock:
        pid = c.pid()
        if not pid:
            c.applied = None
            return
        connected = c.status(max_age=0 if force else 5).get("state") == "connected"
        with STATE_LOCK:
            table = dict(state["clients"].get(c.id, {}))
        reals = sorted(table) if connected else []
        
        src = {}
        if reals:
            rc, out = nsrun(pid, ["ip", "-o", "-batch", "-"], inp="".join(f"route get {r}\n" for r in reals))
            for line in out.splitlines():
                parts = line.split()
                if parts and parts[0] in table and " src " in line:
                    src[parts[0]] = parts[parts.index("src") + 1]
        
        want = (pid, connected, tuple((r, table[r]["fake"], src.get(r)) for r in reals))
        if want == c.applied and not force:
            return
        
        rules = ["*nat", ":KVN-FAKE - [0:0]", ":KVN-SNAT - [0:0]"]
        for r in reals:
            if r not in src:
                continue
            rules.append(f"-A KVN-FAKE -d {table[r]['fake']}/32 -j DNAT --to-destination {r}")
            rules.append(f"-A KVN-SNAT -d {r}/32 -m conntrack --ctstate DNAT --ctorigdst {FAKE_NET} "
                         f"-j SNAT --to-source {src[r]}")
        rules += ["COMMIT", "*filter", ":KVN-GUARD - [0:0]",
                  f"-A KVN-GUARD -d {FAKE_NET} -j REJECT --reject-with icmp-net-unreachable", "COMMIT", ""]
        
        rc, out = nsrun(pid, ["iptables-restore", "-n"], inp="\n".join(rules))
        if rc != 0:
            log(f"{c.id}: iptables-restore error: {out.strip()}")
            return
        
        for table_, chain, rule, how in (("nat", "PREROUTING", ["-d", str(FAKE_NET), "-j", "KVN-FAKE"], "-I"),
                                         ("nat", "POSTROUTING", ["-j", "KVN-SNAT"], "-A"),
                                         ("filter", "FORWARD", ["-j", "KVN-GUARD"], "-I")):
            if nsrun(pid, ["iptables", "-t", table_, "-C", chain] + rule)[0] != 0:
                nsrun(pid, ["iptables", "-t", table_, how, chain] + rule)
        
        nsrun(pid, ["sysctl", "-q", "-w", "net.ipv4.ip_forward=1",
                    "net.ipv4.conf.all.send_redirects=0", "net.ipv4.conf.eth0.send_redirects=0"])
        c.applied = want
        log(f"{c.id}: rules updated ({'tunnel up' if connected else 'tunnel down'}, addresses: {len([r for r in reals if r in src])})")


def apply_host():
    """Set up routes and firewall rules on kvn-hub host."""
    run(["ip", "route", "replace", "unreachable", str(FAKE_NET)])
    want = {}
    for c in clients.values():
        if c.enabled:
            want[str(c.pool)] = c.container_ip
            run(["ip", "route", "replace", str(c.pool), "via", c.container_ip])
    
    rc, out = run(["ip", "-4", "route", "show"])
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1] == "via" and "/" in parts[0] and parts[0] not in want:
            try:
                net = ipaddress.ip_network(parts[0])
            except ValueError:
                continue
            if net != FAKE_NET and net.subnet_of(FAKE_NET):
                run(["ip", "route", "del", parts[0]])
    
    run(["iptables", "-N", "KVN-FWD"])
    run(["iptables", "-F", "KVN-FWD"])
    run(["iptables", "-A", "KVN-FWD", "-d", str(FAKE_NET), "-j", "ACCEPT"])
    if run(["iptables", "-C", "DOCKER-USER", "-j", "KVN-FWD"])[0] != 0:
        run(["iptables", "-I", "DOCKER-USER", "1", "-j", "KVN-FWD"])
    
    run(["iptables", "-t", "nat", "-N", "KVN-HOST"])
    run(["iptables", "-t", "nat", "-F", "KVN-HOST"])
    run(["iptables", "-t", "nat", "-A", "KVN-HOST", "-d", str(FAKE_NET), "-o", "br-+", "-j", "MASQUERADE"])
    if run(["iptables", "-t", "nat", "-C", "POSTROUTING", "-j", "KVN-HOST"])[0] != 0:
        run(["iptables", "-t", "nat", "-I", "POSTROUTING", "1", "-j", "KVN-HOST"])


def maintenance():
    """Background maintenance: reload configs and refresh rules."""
    n = 0
    while True:
        try:
            now = {p: os.stat(p).st_mtime for p in glob.glob(CLIENTS_GLOB)}
            changed = now != _mtimes
            if changed:
                load_clients()
                log("client.json changed - reloaded")
            if changed or n % 15 == 0:
                apply_host()
            for c in list(clients.values()):
                if changed or n % 15 == 0:
                    sync_static(c)
        except Exception as ex:
            log("Maintenance error:", ex)
        n += 1
        time.sleep(1)


def read_name(msg, off):
    """Parse DNS name from packet (handles compression)."""
    labels, jumped, end = [], False, off
    for _ in range(128):
        ln = msg[off]
        if ln & 0xC0 == 0xC0:
            if not jumped:
                end = off + 2
            off = ((ln & 0x3F) << 8) | msg[off + 1]
            jumped = True
            continue
        off += 1
        if ln == 0:
            break
        labels.append(msg[off:off + ln].decode("ascii", "replace"))
        off += ln
    return ".".join(labels), (end if jumped else off)


def parse_query(msg):
    """Parse DNS query. Returns (id, flags, name, type, class, end) or None."""
    if len(msg) < 12:
        return None
    qid, flags, qd = struct.unpack("!HHH", msg[:6])
    if qd != 1 or flags & 0x8000:
        return None
    name, off = read_name(msg, 12)
    qtype, qclass = struct.unpack("!HH", msg[off:off + 4])
    return qid, flags, name.lower().strip("."), qtype, qclass, off + 4


def a_records(resp):
    """Extract A records from DNS response."""
    rcode = resp[3] & 0x0F
    qd, an = struct.unpack("!HH", resp[4:8])
    off, ips = 12, []
    for _ in range(qd):
        _, off = read_name(resp, off)
        off += 4
    for _ in range(an):
        _, off = read_name(resp, off)
        rtype, _, _, rdlen = struct.unpack("!HHIH", resp[off:off + 10])
        off += 10
        if rtype == 1 and rdlen == 4:
            ips.append(socket.inet_ntoa(resp[off:off + 4]))
        off += rdlen
    return rcode, ips


def reply(query, qend, rcode=0, answers=(), rtype=1):
    """Build DNS response."""
    qid, flags = struct.unpack("!HH", query[:4])
    hdr = struct.pack("!HHHHHH", qid, 0x8000 | (flags & 0x0100) | 0x0080 | rcode, 1, len(answers), 0, 0)
    body = query[12:qend]
    for data in answers:
        body += struct.pack("!HHHIH", 0xC00C, rtype, 1, TTL, len(data)) + data
    return hdr + body


def encode_name(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".") if p) + b"\0"


def udp_ask(server, msg, ns_pid=None, timeout=2.5):
    """Send DNS query via UDP, optionally from container namespace."""
    if ns_pid:
        fd = os.open(f"/proc/{ns_pid}/ns/net", os.O_RDONLY)
        try:
            with NS_LOCK:
                os.setns(fd, os.CLONE_NEWNET)
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                finally:
                    os.setns(SELF_NS, os.CLONE_NEWNET)
        finally:
            os.close(fd)
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    with s:
        s.settimeout(timeout)
        s.sendto(msg, (server, 53))
        while True:
            data, _ = s.recvfrom(65535)
            if data[:2] == msg[:2]:
                return data


def tcp_ask(server, msg, timeout=4):
    with socket.create_connection((server, 53), timeout=timeout) as s:
        s.sendall(struct.pack("!H", len(msg)) + msg)
        ln = struct.unpack("!H", recv_exact(s, 2))[0]
        return recv_exact(s, ln)


def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        part = s.recv(n - len(buf))
        if not part:
            raise ConnectionError("connection closed")
        buf += part
    return buf


def ask_upstream(msg, tcp):
    """Forward query to upstream DNS."""
    for attempt in range(2):
        try:
            return tcp_ask(conf["upstream"], msg) if tcp else udp_ask(conf["upstream"], msg)
        except OSError:
            continue
    return None


def ask_client(c, msg):
    """Query client's DNS server from inside their container."""
    st = c.status()
    servers = c.servers or st.get("dns", [])
    pid = c.pid()
    if not servers or not pid:
        return None
    for srv in servers:
        try:
            return udp_ask(srv, msg, ns_pid=pid)
        except OSError:
            continue
    return None


SERVFAIL, NXDOMAIN = 2, 3


def handle(msg, tcp=False):
    try:
        reload_if_changed()
    except (OSError, ValueError) as ex:
        log("Could not reload client.json:", ex)
    
    q = parse_query(msg)
    if not q:
        return ask_upstream(msg, tcp)
    qid, flags, name, qtype, qclass, qend = q

    if name.endswith(".in-addr.arpa") and qtype == 12:
        try:
            ip = ".".join(reversed(name[:-len(".in-addr.arpa")].split(".")))
            if ipaddress.ip_address(ip) in FAKE_NET:
                _, _, e = reverse(ip)
                if e and e["names"]:
                    return reply(msg, qend, answers=[encode_name(e["names"][0])], rtype=12)
                return reply(msg, qend, rcode=NXDOMAIN)
        except ValueError:
            pass

    c = find_client(name)
    if not c or name in c.passthrough:
        return ask_upstream(msg, tcp)

    if name in c.static:
        if qtype != 1:
            return reply(msg, qend)
        fake, new = fake_for(c, c.static[name], name)
        if new:
            apply_client(c, force=True)
        return reply(msg, qend, answers=[socket.inet_aton(fake)])

    if c.status().get("state") != "connected":
        return reply(msg, qend, rcode=SERVFAIL)
    
    if qtype == 28:
        return reply(msg, qend)
    
    resp = ask_client(c, msg)
    if resp is None:
        return reply(msg, qend, rcode=SERVFAIL)
    if qtype != 1:
        return resp
    
    rcode, ips = a_records(resp)
    if rcode != 0:
        return reply(msg, qend, rcode=rcode)
    
    out, need_apply = [], False
    for ip in ips:
        if c.should_map(ip):
            fake, new = fake_for(c, ip, name)
            need_apply |= new
            out.append(fake)
        else:
            out.append(ip)
    
    if need_apply:
        apply_client(c, force=True)
    return reply(msg, qend, answers=[socket.inet_aton(x) for x in dict.fromkeys(out)])


class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        try:
            resp = handle(data)
        except Exception as ex:
            log("Query error:", ex)
            resp = None
        if resp:
            if len(resp) > 512:
                q = parse_query(data)
                if q:
                    resp = struct.pack("!HHHHHH", q[0], 0x8000 | 0x0200 | 0x0100 | 0x0080, 1, 0, 0, 0) + data[12:q[5]]
            sock.sendto(resp, self.client_address)


class TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        s = self.request
        s.settimeout(10)
        try:
            while True:
                ln = struct.unpack("!H", recv_exact(s, 2))[0]
                resp = handle(recv_exact(s, ln), tcp=True)
                if not resp:
                    return
                s.sendall(struct.pack("!H", len(resp)) + resp)
        except (OSError, ConnectionError, struct.error):
            return


class UDPServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True


class TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    load_clients()
    apply_host()
    for c in clients.values():
        sync_static(c)
    addr = (conf["listen"], 53)
    udp, tcp = UDPServer(addr, UDPHandler), TCPServer(addr, TCPHandler)
    threading.Thread(target=tcp.serve_forever, daemon=True).start()
    threading.Thread(target=maintenance, daemon=True).start()
    log(f"kvn-dns listening on {addr[0]}:53, upstream {conf['upstream']}, clients: {', '.join(clients)}")
    udp.serve_forever()
