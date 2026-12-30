"""Cisco AnyConnect VPN driver (official Linux client with IKEv2)."""
import html
import os
import re
import shutil
import subprocess
import tempfile

from .base import VpnDriver, DriverRegistry


HOST_RX = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
CLIENTS_DIR = "/opt/kvn/clients"

e = html.escape


def _cisco_file_exists(client: dict, rel: str) -> bool:
    """Check if a client file exists without reading it."""
    if not rel:
        return False
    path = os.path.join(CLIENTS_DIR, client["id"], rel)
    r = subprocess.run(["sudo", "-n", "test", "-f", path], capture_output=True, timeout=10)
    return r.returncode == 0


def _write_client_file(cid: str, rel: str, data: bytes, mode: int = 0o600) -> str:
    """Safely write a client file (XML profile or PEM in secret/)."""
    path = os.path.join(CLIENTS_DIR, cid, rel)
    directory = os.path.dirname(path)
    dir_mode = "700" if rel.startswith("secret/") else "755"
    
    r = subprocess.run(["sudo", "-n", "mkdir", "-p", "-m", dir_mode, directory],
                       capture_output=True, text=True, timeout=10)
    if r.returncode != 0:
        return f"Could not create directory for {rel}."
    subprocess.run(["sudo", "-n", "chmod", dir_mode, directory], capture_output=True, timeout=10)
    
    fd, tmp = tempfile.mkstemp(prefix="kvn-file-", dir="/dev/shm" if os.path.isdir("/dev/shm") else None)
    try:
        os.write(fd, data)
        os.close(fd)
        fd = -1
        os.chmod(tmp, 0o600)
        r = subprocess.run(["sudo", "-n", "install", "-m", f"{mode:o}", "-o", "root", "-g", "root", tmp, path],
                           capture_output=True, text=True, timeout=10)
        if r.returncode != 0:
            return f"Could not save file {rel}."
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            os.remove(tmp)
        except FileNotFoundError:
            pass
    return ""


def _extract_pfx_to_pem(payload: bytes, pfx_password: str) -> tuple[bytes, bytes, str]:
    """Extract .pfx/.p12 to PEM files using openssl.
    
    Returns (cert_pem, key_pem, error_message).
    """
    if len(payload) > 512 * 1024:
        return b"", b"", "File .pfx/.p12 too large (max 512 KB)"
    
    fd, tmp = tempfile.mkstemp(prefix="kvn-pfx-", suffix=".pfx",
                               dir="/dev/shm" if os.path.isdir("/dev/shm") else None)
    try:
        os.write(fd, payload)
        os.close(fd)
        fd = -1
        os.chmod(tmp, 0o600)
        env = dict(os.environ)
        env["PFX_PASS"] = pfx_password or ""
        
        def run_pair(extra):
            c = subprocess.run(
                ["openssl", "pkcs12", "-in", tmp, "-nokeys", "-passin", "env:PFX_PASS", *extra],
                env=env, capture_output=True, timeout=15,
            )
            if c.returncode != 0:
                return b"", b"", c.stderr.decode("utf-8", "replace")
            k = subprocess.run(
                ["openssl", "pkcs12", "-in", tmp, "-nocerts", "-nodes", "-passin", "env:PFX_PASS", *extra],
                env=env, capture_output=True, timeout=15,
            )
            if k.returncode != 0:
                return b"", b"", k.stderr.decode("utf-8", "replace")
            return c.stdout, k.stdout, ""
        
        cert_pem, key_pem, err_out = run_pair([])
        if err_out:
            cert_pem, key_pem, err_out2 = run_pair(["-legacy"])
            if err_out2:
                combined = (err_out + " " + err_out2).lower()
                if "mac verify" in combined or "invalid password" in combined or "bad decrypt" in combined:
                    return b"", b"", "Could not extract .pfx/.p12: invalid password."
                return b"", b"", "Could not extract .pfx/.p12: check file and password."
        
        if b"-----BEGIN CERTIFICATE-----" not in cert_pem or b"-----BEGIN" not in key_pem:
            return b"", b"", "No certificate and private key found in .pfx/.p12 file."
        return cert_pem, key_pem, ""
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            os.remove(tmp)
        except FileNotFoundError:
            pass


def _save_cisco_uploads(cid: str, files: dict, cisco_dict: dict, pfx_password: str = "") -> str:
    """Validate and save uploaded XML profile, .pfx/.p12 or separate PEM files."""
    uploads = [
        ("cisco_profile", "profile", "profile.xml", 0o644, 512 * 1024, b"<", "XML profile must be a valid XML file (max 512 KB)"),
        ("cisco_cert", "cert", "secret/client.pem", 0o600, 256 * 1024, b"-----BEGIN", "Certificate must be in PEM format (max 256 KB)"),
        ("cisco_key", "key", "secret/client.key", 0o600, 256 * 1024, b"-----BEGIN", "Private key must be in PEM format (max 256 KB)"),
    ]
    
    for field, key, rel, mode, limit, marker, err_msg in uploads:
        item = files.get(field)
        if not item:
            continue
        _fname, payload = item
        if not payload:
            continue
        if len(payload) > limit or marker not in payload:
            return err_msg
        
        target_rel = rel
        if field == "cisco_profile" and _fname:
            base = os.path.basename(_fname.replace("\\", "/")).strip()
            safe = re.sub(r"[^A-Za-z0-9._-]", "_", base)
            if safe.lower().endswith(".xml") and len(safe) <= 128 and not safe.startswith("."):
                target_rel = safe
        
        err = _write_client_file(cid, target_rel, payload, mode=mode)
        if err:
            return err
        
        old_rel = cisco_dict.get(key)
        if field == "cisco_profile" and old_rel and old_rel != target_rel and "/" not in old_rel and old_rel.lower().endswith(".xml"):
            subprocess.run(["sudo", "-n", "rm", "-f", os.path.join(CLIENTS_DIR, cid, old_rel)],
                           capture_output=True, timeout=10)
        cisco_dict[key] = target_rel
    
    pfx_item = files.get("cisco_pfx")
    if pfx_item and pfx_item[1]:
        cert_pem, key_pem, err = _extract_pfx_to_pem(pfx_item[1], pfx_password)
        if err:
            return err
        err = _write_client_file(cid, "secret/client.pem", cert_pem, mode=0o600)
        if err:
            return err
        err = _write_client_file(cid, "secret/client.key", key_pem, mode=0o600)
        if err:
            return err
        cisco_dict["cert"] = "secret/client.pem"
        cisco_dict["key"] = "secret/client.key"
    
    return ""


def _kerio_passthrough(server: str, domains: list) -> list:
    """Generate passthrough list."""
    return [server] if not re.fullmatch(r"[\d.]+", server) and any(
        server == d or server.endswith("." + d) for d in domains) else []


class CiscoDriver(VpnDriver):
    """Cisco AnyConnect VPN driver (IKEv2 with official Linux client)."""
    
    @property
    def id(self) -> str:
        return "cisco"
    
    @property
    def label(self) -> str:
        return "Cisco AnyConnect (IKEv2)"
    
    @property
    def description(self) -> str:
        return "Cisco AnyConnect with IKEv2, XML profile, client certificates, and 2FA support"
    
    @property
    def image(self) -> str:
        return "kvn-cisco:local"
    
    @property
    def proprietary_note(self) -> str:
        return "Requires the official Cisco AnyConnect installer (not included)."
    
    @property
    def auth_fields(self) -> list[str]:
        return ["user", "password"]
    
    def container_spec(self, client: dict) -> dict:
        return {
            "image": self.image,
            "cap_add": ["NET_ADMIN"],
            "devices": ["/dev/net/tun"],
            "sysctls": {
                "net.ipv4.ip_forward": "1",
                "net.ipv4.conf.all.send_redirects": "0",
            },
            "tmpfs": {"/run/kvn": "mode=0700,size=16m"},
        }
    
    def needs_otp(self, client: dict) -> bool:
        return "otp" in (client.get("auth_fields") or [])
    
    def needs_group(self, client: dict) -> bool:
        return True
    
    def get_server(self, client: dict) -> str:
        return (client.get("cisco") or {}).get("server") or ""
    
    def _cisco_conf(self, client: dict) -> dict:
        return client.get("cisco") or {}
    
    def _parse_form(self, form: dict, clients: list, own_id: str | None = None) -> tuple[dict | None, str]:
        """Parse and validate Cisco form fields."""
        title = form.get("title", [""])[0].strip()
        server = (form.get("cisco_server", [""])[0] or form.get("server", [""])[0]).strip()
        group = form.get("cisco_group", [""])[0].strip()
        user = form.get("user", [""])[0].strip()
        otp = form.get("cisco_otp", [""])[0] in ("1", "on", "true")
        
        if not title or len(title) > 40:
            return None, "Title: 1-40 characters"
        if not server or not HOST_RX.match(server):
            return None, "Cisco server: enter domain name or IP address"
        if group and (not group.isprintable() or len(group) > 128):
            return None, "Group: printable characters, up to 128"
        
        from ..app import valid_login
        if user and not valid_login(user):
            return None, "Login contains invalid characters or exceeds 128 characters"
        
        return {"title": title, "server": server, "group": group, "user": user, "otp": otp}, ""
    
    def create_client(self, form: dict, files: dict, clients: list) -> tuple[dict | None, str]:
        fields, err = self._parse_form(form, clients)
        if err:
            return None, err
        
        from ..app import free_pool, free_container_ip
        
        pool = free_pool(clients)
        ip = free_container_ip(clients)
        if not pool or not ip:
            return None, "No free address ranges available"
        
        cid = form.get("id", [""])[0].strip().lower()
        auth = ["user", "password", "otp"] if fields["otp"] else ["user", "password"]
        cisco_cfg = {"server": fields["server"], "group": fields["group"], "profile": "", "cert": "", "key": ""}
        
        return {
            "id": cid,
            "title": fields["title"],
            "type": "cisco",
            "managed": True,
            "enabled": True,
            "container": f"kvn-{cid}",
            "container_ip": ip,
            "vpn": self.label,
            "gateway": fields["server"],
            "auth_fields": auth,
            "user": fields["user"],
            "cisco": cisco_cfg,
            "dns": {"domains": [], "pool": pool, "passthrough": [], "static": {}, "servers": []},
            "_files": files,
            "_pfx_password": form.get("pfx_password", [""])[0],
        }, ""
    
    def on_client_created(self, client: dict) -> str:
        """Process uploaded files after client creation."""
        from ..app import ctl, update_client_json
        
        files = client.pop("_files", {})
        pfx_pass = client.pop("_pfx_password", "")
        cisco_cfg = dict(client.get("cisco") or {})
        
        up_err = _save_cisco_uploads(client["id"], files, cisco_cfg, pfx_password=pfx_pass)
        if up_err:
            return up_err
        
        if any(cisco_cfg.get(k) for k in ("profile", "cert", "key")):
            update_client_json(client, lambda d: d.__setitem__("cisco", dict(d.get("cisco") or {}, **cisco_cfg)))
            ctl(client, "render", timeout=15)
        
        return ""
    
    def validate_config(self, client: dict) -> str:
        cfg = self._cisco_conf(client)
        if not cfg.get("server"):
            return "No Cisco server configured"
        return ""
    
    def save_settings(self, client: dict, form: dict, files: dict) -> str:
        from ..app import update_client_json, ctl, load_clients
        
        fields, err = self._parse_form(form, load_clients(), own_id=client["id"])
        if err:
            return err
        
        cisco_cfg = dict(self._cisco_conf(client))
        cisco_cfg["server"] = fields["server"]
        cisco_cfg["group"] = fields["group"]
        
        pfx_pass = form.get("pfx_password", [""])[0]
        up_err = _save_cisco_uploads(client["id"], files, cisco_cfg, pfx_password=pfx_pass)
        if up_err:
            return up_err
        
        auth = ["user", "password", "otp"] if fields["otp"] else ["user", "password"]
        
        def change(data):
            data["title"] = fields["title"]
            data["gateway"] = fields["server"]
            data["user"] = fields["user"]
            data["auth_fields"] = auth
            data["cisco"] = cisco_cfg
            data.setdefault("dns", {})["passthrough"] = _kerio_passthrough(
                fields["server"], data.get("dns", {}).get("domains", [])
            )
        
        update_client_json(client, change)
        
        if files.get("cisco_profile") and files["cisco_profile"][1]:
            ctl(client, "render", timeout=15)
        
        return ""
    
    def render_settings_form(self, client: dict, pending_data: dict | None = None) -> str:
        from ..app import saved_user
        
        cid = e(client["id"])
        cfg = self._cisco_conf(client)
        has_prof = _cisco_file_exists(client, cfg.get("profile", ""))
        has_cert = _cisco_file_exists(client, cfg.get("cert", ""))
        has_key = _cisco_file_exists(client, cfg.get("key", ""))
        
        st = lambda ok: '<span class="badge ok">loaded</span>' if ok else '<span class="badge off">not loaded</span>'
        otp_chk = " checked" if self.needs_otp(client) else ""
        
        return f'''<h3>Cisco AnyConnect (IKEv2) Settings</h3>
<form method="post" action="/cisco/{cid}" enctype="multipart/form-data" autocomplete="off">
<label>Title<br><input name="title" value="{e(client.get("title", client["id"]))}" required></label>
<label>Cisco AnyConnect Server<br><input name="cisco_server" value="{e(cfg.get("server", ""))}" placeholder="vpn.example.com" required></label>
<label>Group (Tunnel Group, optional)<br><input name="cisco_group" value="{e(cfg.get("group", ""))}" placeholder="e.g., Corp_VPN"></label>
<label>Login<br><input name="user" value="{e(saved_user(client))}" placeholder="login (can enter later)"></label>
<label><input type="checkbox" name="cisco_otp" value="1"{otp_chk}> Requires one-time code (2FA / OTP) at connect</label>
<label>XML Profile ({st(has_prof)}) - leave empty to keep current<br><input name="cisco_profile" type="file" accept=".xml"></label>
<label>Certificate .pfx / .p12 (alternative to separate PEM files)<br><input name="cisco_pfx" type="file" accept=".pfx,.p12"></label>
<label>Password for .pfx / .p12 (one-time, not saved)<br><input name="pfx_password" type="password" value="" autocomplete="new-password" placeholder="leave empty if none"></label>
<label>Client Certificate PEM ({st(has_cert)}) - stored in secret/<br><input name="cisco_cert" type="file" accept=".pem,.crt,.cer"></label>
<label>Private Key PEM ({st(has_key)}) - stored in secret/ (600, root)<br><input name="cisco_key" type="file" accept=".key,.pem"></label>
<button class="primary">Save</button>
<div class="muted">Password and 2FA code are not saved. Key contents are not sent to browser.</div>
</form>'''
    
    def render_add_form_fields(self, form_values: dict) -> str:
        v = lambda k, d="": e(form_values.get(k, d))
        otp_chk = " checked" if form_values.get("cisco_otp") in ("1", "on", "true") else ""
        
        return f'''<fieldset class="ft" data-type="cisco">
<label>Group (Tunnel Group, optional)<br><input name="cisco_group" value="{v("cisco_group")}" placeholder="e.g., Corp_VPN"></label>
<label><input type="checkbox" name="cisco_otp" value="1"{otp_chk}> Requires one-time code (2FA / OTP)</label>
<label>XML Profile (optional, can upload later)<br><input name="cisco_profile" type="file" accept=".xml"></label>
<label>Certificate .pfx / .p12 (optional, alternative to PEM)<br><input name="cisco_pfx" type="file" accept=".pfx,.p12"></label>
<label>Password for .pfx / .p12 (one-time, not saved)<br><input name="pfx_password" type="password" value="" autocomplete="new-password" placeholder="leave empty if none"></label>
<label>Client Certificate PEM (optional)<br><input name="cisco_cert" type="file" accept=".pem,.crt,.cer"></label>
<label>Private Key PEM (optional)<br><input name="cisco_key" type="file" accept=".key,.pem"></label>
</fieldset>'''


DriverRegistry.register(CiscoDriver())
