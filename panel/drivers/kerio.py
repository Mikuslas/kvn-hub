"""Kerio Control VPN driver."""
import hashlib
import html
import os
import re
import socket
import ssl
import tempfile

from .base import VpnDriver, DriverRegistry


HOST_RX = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
FP_RX = re.compile(r"^([0-9A-F]{2}:){15}[0-9A-F]{2}$")

e = html.escape


def _normalize_fp(text: str) -> str:
    """Normalize fingerprint to 'AA:BB:CC:...' format. Returns empty string if invalid."""
    h = re.sub(r"[^0-9A-Fa-f]", "", text or "").upper()
    fp = ":".join(h[i:i + 2] for i in range(0, len(h), 2))
    return fp if FP_RX.match(fp) else ""


def _fetch_fingerprint(server: str, port: int) -> tuple[str, str, str]:
    """Connect to Kerio server and get certificate fingerprint.
    
    Returns (fingerprint, cert_info, error_message).
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    except (ssl.SSLError, ValueError):
        pass
    
    try:
        with socket.create_connection((server, int(port)), timeout=10) as sock:
            sni = None if re.fullmatch(r"[\d.]+", server) else server
            with ctx.wrap_socket(sock, server_hostname=sni) as t:
                der = t.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError) as ex:
        return "", "", f"Could not get certificate from {server}:{port}: {ex}"
    
    if not der:
        return "", "", "Server did not send a certificate"
    
    h = hashlib.md5(der).hexdigest().upper()
    fp = ":".join(h[i:i + 2] for i in range(0, 32, 2))
    
    info = ""
    try:
        fd, tmp = tempfile.mkstemp(suffix=".pem")
        with os.fdopen(fd, "w") as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
        d = ssl._ssl._test_decode_cert(tmp)
        os.remove(tmp)
        cn = ", ".join(v for rdn in d.get("subject", ()) for k, v in rdn if k == "commonName")
        info = f"CN: {cn or '?'}, expires: {d.get('notAfter', '?')}"
    except Exception:
        pass
    
    return fp, info, ""


def _kerio_passthrough(server: str, domains: list) -> list:
    """Generate passthrough list - server should use regular DNS if in client domains."""
    return [server] if not re.fullmatch(r"[\d.]+", server) and any(
        server == d or server.endswith("." + d) for d in domains) else []


class KerioDriver(VpnDriver):
    """Kerio Control VPN driver."""
    
    @property
    def id(self) -> str:
        return "kerio"
    
    @property
    def label(self) -> str:
        return "Kerio Control VPN"
    
    @property
    def description(self) -> str:
        return "Kerio Control VPN client for Linux"
    
    @property
    def image(self) -> str:
        return "kvn-kerio:local"
    
    @property
    def proprietary_note(self) -> str:
        return "Requires the official Kerio VPN client .deb package (not included)."
    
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
    
    def get_server(self, client: dict) -> str:
        return (client.get("kerio") or {}).get("server") or ""
    
    def _kerio_conf(self, client: dict) -> dict:
        return client.get("kerio") or {}
    
    def _parse_form(self, form: dict, clients: list, own_id: str | None = None) -> tuple[dict | None, str]:
        """Parse and validate Kerio form fields."""
        f = lambda k: form.get(k, [""])[0].strip()
        title = f("title")
        server = f("server").lower().strip(".")
        user = f("user")
        port_s = f("port") or "4090"
        
        if not title:
            return None, "Enter a title"
        if len(title) > 60:
            return None, "Title too long"
        if any(c.get("title", "").lower() == title.lower() and c["id"] != own_id for c in clients):
            return None, f"Client with title '{title}' already exists"
        if not HOST_RX.match(server):
            return None, "Enter Kerio server: hostname (vpn.example.com) or IP address"
        if not port_s.isdigit() or not 1 <= int(port_s) <= 65535:
            return None, "Port must be 1-65535 (default: 4090)"
        
        from ..app import valid_login
        if user and not valid_login(user):
            return None, "Login contains invalid characters or exceeds 128 characters"
        
        return {"title": title, "server": server, "port": int(port_s), "user": user}, ""
    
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
        
        return {
            "id": cid,
            "title": fields["title"],
            "type": "kerio",
            "managed": True,
            "enabled": True,
            "container": f"kvn-{cid}",
            "container_ip": ip,
            "vpn": self.label,
            "gateway": f"{fields['server']}:{fields['port']}",
            "auth_fields": self.auth_fields,
            "user": fields["user"],
            "kerio": {"server": fields["server"], "port": fields["port"], "fingerprint": ""},
            "dns": {
                "domains": [],
                "pool": pool,
                "passthrough": [],
                "static": {},
                "servers": [],
            },
        }, ""
    
    def validate_config(self, client: dict) -> str:
        k = self._kerio_conf(client)
        if not k.get("server"):
            return "No Kerio server configured"
        return ""
    
    def save_settings(self, client: dict, form: dict, files: dict) -> str:
        from ..app import update_client_json, load_clients
        
        fields, err = self._parse_form(form, load_clients(), own_id=client["id"])
        if err:
            return err
        
        def change(data):
            k = data.setdefault("kerio", {})
            if k.get("server") != fields["server"] or int(k.get("port") or 4090) != fields["port"]:
                k["fingerprint"] = ""
            k["server"] = fields["server"]
            k["port"] = fields["port"]
            data["title"] = fields["title"]
            data["user"] = fields["user"]
            data["gateway"] = f"{fields['server']}:{fields['port']}"
            data.setdefault("dns", {})["passthrough"] = _kerio_passthrough(
                fields["server"], data["dns"].get("domains", [])
            )
        
        update_client_json(client, change)
        return ""
    
    def handle_action(self, client: dict, action: str, form: dict) -> tuple[bool, str]:
        """Handle Kerio-specific actions (fingerprint fetch/accept)."""
        from ..app import update_client_json
        
        k = self._kerio_conf(client)
        
        if action == "kerio-fp":
            fp, info, err = _fetch_fingerprint(k.get("server", ""), int(k.get("port") or 4090))
            if err:
                return False, err
            return True, f"fetched:{fp}:{info}"
        
        if action == "kerio-fp-accept":
            fp = _normalize_fp(form.get("fp", [""])[0])
            if not fp:
                return False, "Fingerprint must be 16 hex pairs (MD5), e.g., 4A:5E:..."
            if fp == k.get("fingerprint", ""):
                return True, f"Fingerprint {fp} already accepted, no changes."
            update_client_json(client, lambda d: d.setdefault("kerio", {}).__setitem__("fingerprint", fp))
            return True, f"Fingerprint {fp} accepted."
        
        return False, "Unknown action"
    
    def render_settings_form(self, client: dict, pending_data: dict | None = None) -> str:
        from ..app import saved_user
        
        cid = e(client["id"])
        k = self._kerio_conf(client)
        
        h = [
            '<h3>Kerio Settings</h3>',
            f'<form method="post" action="/kerio/{cid}" autocomplete="off">',
            f'<label>Title<br><input name="title" value="{e(client.get("title", ""))}" required></label>',
            f'<label>Kerio Server<br><input name="server" value="{e(k.get("server", ""))}" placeholder="vpn.example.com" required></label>',
            f'<label>Port<br><input name="port" value="{e(str(k.get("port") or 4090))}" inputmode="numeric"></label>',
            f'<label>Login<br><input name="user" value="{e(saved_user(client))}" placeholder="login"></label>',
            '<button class="primary">Save</button>',
            '<div class="muted">Password is not stored here - enter it in the Connect dialog. '
            'Changing server or port resets the accepted fingerprint.</div></form>',
            '<h3>Server Certificate</h3>',
        ]
        
        fp = k.get("fingerprint", "")
        pend = pending_data if pending_data and pending_data.get("server") == k.get("server") \
            and pending_data.get("port") == int(k.get("port") or 4090) else None
        shown = pend["fp"] if pend else fp
        n = _normalize_fp(shown)
        changed = bool(n) and n != fp
        
        hint, hint_cls = self._fp_hint(fp, shown)
        info = f' <span class="fpinfo muted">({e(pend.get("info", ""))})</span>' if pend and pend.get("info") else ""
        
        h.append(f'''<form method="post" action="/kerio-fp-accept/{cid}" autocomplete="off">
<label>Fingerprint (MD5)<br>
<input name="fp" id="fp-{cid}" value="{e(shown)}" data-accepted="{e(fp)}" 
placeholder="AA:BB:CC:... (16 pairs)" style="width:420px" oninput="fpCheck('{cid}')"></label>
<div id="fp-hint-{cid}" class="{hint_cls}">{hint}{info}</div>
<button type="submit" formaction="/kerio-fp/{cid}">Fetch Fingerprint from Server</button> 
<button class="primary" id="fp-accept-{cid}"{"" if changed else " disabled"}>Accept</button>
<div class="muted">Verify the fingerprint with your Kerio administrator before accepting.</div></form>''')
        
        return "\n".join(h)
    
    def render_add_form_fields(self, form_values: dict) -> str:
        v = lambda k, d="": e(form_values.get(k, d))
        return f'''<fieldset class="ft" data-type="kerio">
<label>Kerio Port<br><input name="port" value="{v("port", "4090")}" inputmode="numeric"></label>
</fieldset>'''
    
    def _fp_hint(self, accepted: str, shown: str) -> tuple[str, str]:
        """Generate hint text and CSS class for fingerprint field."""
        n = _normalize_fp(shown)
        if not shown:
            return ("Fingerprint not accepted yet. Click 'Fetch Fingerprint from Server' "
                    "or paste it manually, verify, then click 'Accept'.", "note")
        if not n:
            return ("Fingerprint must be 16 hex pairs (MD5), e.g., 4A:5E:...", "note")
        if not accepted:
            return "Fingerprint not yet accepted - verify and click 'Accept'.", "note"
        if n == accepted:
            return "Matches accepted fingerprint.", "muted"
        return "<b>Fingerprint differs from accepted</b> - verify and click 'Accept'.", "note"


DriverRegistry.register(KerioDriver())
