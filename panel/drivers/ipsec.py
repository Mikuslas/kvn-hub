"""IPsec VPN driver (FortiGate-style: IKEv1/IKEv2 with PSK + XAuth/EAP)."""
import html
import ipaddress
import os
import re

from .base import VpnDriver, DriverRegistry


IPSEC_ENC = ("aes128", "aes192", "aes256", "3des")
IPSEC_HASH = ("md5", "sha1", "sha256", "sha384", "sha512")
IPSEC_DH = {
    "1": "modp768", "2": "modp1024", "5": "modp1536", "14": "modp2048",
    "15": "modp3072", "16": "modp4096", "19": "ecp256", "20": "ecp384", "21": "ecp521"
}
TIME_RX = re.compile(r"^[0-9]{1,5}[smhd]$")
TS_RX = re.compile(r"^\d+\.\d+\.\d+\.\d+/\d{1,2}$")
HOST_RX = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")

IPSEC_DEFAULT = {
    "ike_version": 1, "aggressive": True,
    "phase1": {"proposals": ["aes128-sha1", "aes256-sha256"], "dh": ["modp1536"], "rekey_time": "23h"},
    "phase2": {"proposals": ["aes128-sha1", "aes256-sha256"], "pfs": True, "dh": ["modp1536"], "rekey_time": "11h"},
    "local_id": "", "nat_t": "auto", "dpd_delay": 20, "remote_ts": "0.0.0.0/0",
}

e = html.escape


def _parse_pairs(text, what):
    """Parse encryption-hash pairs like 'aes128-sha1'."""
    out = []
    for x in re.split(r"[\n,;]+", text or ""):
        x = re.sub(r"[\s/]+", "-", x.strip().lower())
        if not x:
            continue
        m = re.fullmatch(r"([a-z0-9]+)-([a-z0-9]+)", x)
        if not m or m.group(1) not in IPSEC_ENC or m.group(2) not in IPSEC_HASH:
            return None, (f"{what}: '{x}' - need 'cipher-hash', cipher from {', '.join(IPSEC_ENC)}, "
                          f"hash from {', '.join(IPSEC_HASH)} (e.g., aes128-sha1)")
        if x not in out:
            out.append(x)
    if not out:
        return None, f"{what}: need at least one proposal (e.g., aes128-sha1)"
    return out, ""


def _parse_dh(values, what, required):
    """Parse DH group numbers."""
    out = []
    for v in values:
        for x in re.split(r"[\s,;]+", v):
            if not x:
                continue
            if x not in IPSEC_DH:
                return None, f"{what}: unknown DH group '{x}'"
            if IPSEC_DH[x] not in out:
                out.append(IPSEC_DH[x])
    if required and not out:
        return None, f"{what}: select at least one DH group"
    return out, ""


def _parse_rekey(text, what):
    """Parse rekey time like '23h' or '86400s'."""
    x = (text or "").strip().lower().replace(" ", "")
    if re.fullmatch(r"[0-9]{1,6}", x):
        x += "s"
    if not TIME_RX.match(x) or int(x[:-1]) < 1:
        return None, f"{what}: key lifetime - number with unit: 86400s, 1440m, 23h or 1d"
    return x, ""


def _dh_boxes(name, selected):
    """Render DH group checkboxes."""
    num = {v: k for k, v in IPSEC_DH.items()}
    sel = {num[x] for x in selected if x in num}
    return " ".join(
        f'<label style="display:inline-block;margin:2px 10px 2px 0">'
        f'<input type="checkbox" name="{name}" value="{n}"{" checked" if n in sel else ""}> DH {n}</label>'
        for n in IPSEC_DH
    )


class IpsecDriver(VpnDriver):
    """IPsec VPN driver for FortiGate-style connections."""
    
    @property
    def id(self) -> str:
        return "ipsec"
    
    @property
    def label(self) -> str:
        return "IPsec VPN"
    
    @property
    def description(self) -> str:
        return "FortiGate-style IPsec: IKEv1 (PSK + XAuth) or IKEv2 (PSK + EAP)"
    
    @property
    def image(self) -> str:
        return "kvn-ipsec:local"
    
    @property
    def auth_fields(self) -> list[str]:
        return ["user", "password", "psk"]
    
    def container_spec(self, client: dict) -> dict:
        return {
            "image": self.image,
            "cap_add": ["NET_ADMIN", "NET_RAW"],
            "devices": [],
            "sysctls": {},
            "tmpfs": {"/run/kvn": "mode=0700,size=16m"},
        }
    
    def needs_group(self, client: dict) -> bool:
        return False
    
    def get_server(self, client: dict) -> str:
        return (client.get("ipsec") or {}).get("server") or ""
    
    def get_vpn_text(self, client: dict) -> str:
        ipsec = client.get("ipsec") or {}
        if int(ipsec.get("ike_version", 1)) == 2:
            return "IPsec VPN (IKEv2, PSK + EAP)"
        return f"IPsec VPN (IKEv1 {'Aggressive' if ipsec.get('aggressive') else 'Main'}, PSK + XAuth)"
    
    def is_deletable(self, client: dict) -> bool:
        return client.get("managed") is True or isinstance(client.get("ipsec"), dict)
    
    def _parse_form(self, form: dict, clients: list, own_id: str | None = None) -> tuple[dict | None, str]:
        """Parse and validate IPsec form fields."""
        f = lambda k, d="": form.get(k, [d])[0].strip()
        title, server = f("title"), f("server").lower().strip(".")
        
        if not title:
            return None, "Enter a title"
        if len(title) > 60:
            return None, "Title too long"
        if any(c.get("title", "").lower() == title.lower() and c["id"] != own_id for c in clients):
            return None, f"Client with title '{title}' already exists"
        if not HOST_RX.match(server):
            return None, "Enter remote gateway: IP address or hostname (e.g., vpn.example.com)"
        
        desc = f("description")
        if len(desc) > 200 or not desc.isprintable():
            return None, "Description: up to 200 printable characters"
        
        ike = f("ike_version", "1")
        if ike not in ("1", "2"):
            return None, "IKE version: 1 or 2"
        
        mode = f("mode", "aggressive")
        if mode not in ("main", "aggressive"):
            return None, "Mode: main or aggressive"
        
        p1, err = _parse_pairs(form.get("p1_pairs", [""])[0], "Phase 1")
        if err:
            return None, err
        
        p1dh, err = _parse_dh(form.get("p1_dh", []), "Phase 1", True)
        if err:
            return None, err
        
        r1, err = _parse_rekey(f("p1_rekey", "23h"), "Phase 1")
        if err:
            return None, err
        
        p2, err = _parse_pairs(form.get("p2_pairs", [""])[0], "Phase 2")
        if err:
            return None, err
        
        pfs = f("p2_pfs") in ("1", "on", "true")
        p2dh, err = _parse_dh(form.get("p2_dh", []), "Phase 2 (PFS)", pfs)
        if err:
            return None, err
        
        r2, err = _parse_rekey(f("p2_rekey", "11h"), "Phase 2")
        if err:
            return None, err
        
        local_id = f("local_id")
        if local_id and (not local_id.isprintable() or len(local_id) > 128):
            return None, "Local ID: up to 128 printable characters"
        
        nat_t = f("nat_t", "auto")
        if nat_t not in ("auto", "always"):
            return None, "NAT traversal: 'auto' or 'always'"
        
        dpd = f("dpd", "20")
        if not dpd.isdigit() or int(dpd) > 3600:
            return None, "DPD interval - seconds from 0 to 3600 (0 = disabled)"
        
        nets = []
        for x in re.split(r"[\s,;]+", f("remote_ts", "0.0.0.0/0")):
            if not x:
                continue
            try:
                n = ipaddress.ip_network(x, strict=False)
                if n.version != 4:
                    raise ValueError
            except ValueError:
                return None, f"Traffic selectors: '{x}' - need IPv4 network, e.g., 10.0.0.0/8 or 0.0.0.0/0"
            nets.append(str(n))
        if not nets:
            nets = ["0.0.0.0/0"]
        
        return {
            "title": title,
            "description": desc,
            "server": server,
            "ipsec": {
                "server": server,
                "ike_version": int(ike),
                "aggressive": mode == "aggressive",
                "phase1": {"proposals": p1, "dh": p1dh, "rekey_time": r1},
                "phase2": {"proposals": p2, "pfs": pfs, "dh": p2dh, "rekey_time": r2},
                "local_id": local_id,
                "nat_t": nat_t,
                "dpd_delay": int(dpd),
                "remote_ts": ",".join(nets),
            },
        }, ""
    
    def create_client(self, form: dict, files: dict, clients: list) -> tuple[dict | None, str]:
        params, err = self._parse_form(form, clients)
        if err:
            return None, err
        
        from ..app import valid_login, free_pool, free_container_ip
        
        user = form.get("user", [""])[0].strip()
        if user and not valid_login(user):
            return None, "Login contains invalid characters or exceeds 128 characters"
        
        pool = free_pool(clients)
        ip = free_container_ip(clients)
        if not pool or not ip:
            return None, "No free address ranges available"
        
        psk = form.get("psk", [""])[0]
        if psk and (not psk.isprintable() or len(psk) > 256):
            return None, "PSK: printable characters, no newlines, up to 256 characters"
        
        cid = form.get("id", [""])[0].strip().lower()
        
        return {
            "id": cid,
            "title": params["title"],
            "description": params["description"],
            "type": "ipsec",
            "managed": True,
            "enabled": True,
            "container": f"kvn-{cid}",
            "container_ip": ip,
            "vpn": self.get_vpn_text({"ipsec": params["ipsec"]}),
            "gateway": params["server"],
            "auth_fields": self.auth_fields,
            "user": user,
            "ipsec": params["ipsec"],
            "dns": {"domains": [], "pool": pool, "passthrough": [], "static": {}, "servers": []},
            "_psk": psk,
        }, ""
    
    def validate_config(self, client: dict) -> str:
        ipsec = client.get("ipsec")
        if not isinstance(ipsec, dict):
            return "Missing ipsec configuration section"
        if not ipsec.get("server"):
            return "No gateway server configured"
        return ""
    
    def save_settings(self, client: dict, form: dict, files: dict) -> str:
        from ..app import (
            valid_login, update_client_json, write_psk,
            PSK_PLACEHOLDER, kerio_passthrough
        )
        
        params, err = self._parse_form(form, [], own_id=client["id"])
        if err:
            return err
        
        user = form.get("user", [""])[0].strip()
        if user and not valid_login(user):
            return "Login contains invalid characters or exceeds 128 characters"
        
        psk = form.get("psk", [""])[0]
        if psk != PSK_PLACEHOLDER and psk and (not psk.isprintable() or len(psk) > 256):
            return "PSK: printable characters, no newlines, up to 256 characters"
        
        import json
        old_ipsec = json.dumps(client.get("ipsec"), sort_keys=True)
        new_ipsec = json.dumps(params["ipsec"], sort_keys=True)
        old_meta = (client.get("title"), client.get("description", ""), client.get("user", ""))
        new_meta = (params["title"], params["description"], user)
        
        if old_ipsec != new_ipsec or old_meta != new_meta:
            def change(data):
                data["title"] = params["title"]
                data["description"] = params["description"]
                data["user"] = user
                data["gateway"] = params["server"]
                data["ipsec"] = params["ipsec"]
                data["vpn"] = self.get_vpn_text({"ipsec": params["ipsec"]})
                data.setdefault("dns", {})["passthrough"] = kerio_passthrough(
                    params["server"], data["dns"].get("domains", [])
                )
            update_client_json(client, change)
        
        if psk != PSK_PLACEHOLDER:
            return write_psk(client, psk)
        return ""
    
    def render_settings_form(self, client: dict, pending_data: dict | None = None) -> str:
        from ..app import saved_user, psk_exists, PSK_PLACEHOLDER
        
        cid = e(client["id"])
        i = client.get("ipsec") or {}
        shown = PSK_PLACEHOLDER if psk_exists(client) else ""
        
        v = self._ipsec_values(client)
        p1 = i.get("phase1", {})
        p2 = i.get("phase2", {})
        
        h = [
            '<h3>IPsec VPN Settings</h3>',
            f'<form method="post" action="/ipsec/{cid}" autocomplete="off">',
            f'<label>Connection Name<br><input name="title" value="{e(client.get("title", ""))}" required></label>',
            f'<label>Description<br><input name="description" value="{e(client.get("description", ""))}"></label>',
            f'<label>Remote Gateway<br><input name="server" value="{e(i.get("server", ""))}" placeholder="IP or hostname" required></label>',
            '<div class="muted">Authentication: Pre-Shared Key + XAuth (IKEv1) or EAP (IKEv2).</div>',
            f'<label>Login (XAuth)<br><input name="user" value="{e(saved_user(client))}" placeholder="login; can be entered at connect time"></label>',
            f'<label>Pre-Shared Key<br><input name="psk" type="password" value="{shown}" autocomplete="new-password"></label>',
        ]
        
        if shown:
            h.append('<div class="muted">Stars indicate a saved key. Enter new value to replace, clear to remove.</div>')
        else:
            h.append('<div class="muted">Not saved yet. Can be entered here or at connect time.</div>')
        
        h.append('<details class="sub"><summary>Advanced Settings</summary>')
        h.append(self._render_advanced_fields(v, _dh_boxes("p1_dh", p1.get("dh", [])),
                                               _dh_boxes("p2_dh", p2.get("dh", [])),
                                               p2.get("pfs", False)))
        h.append('</details>')
        h.append('<button class="primary">Save</button>')
        h.append('<div class="muted">Password is not saved. PSK is stored in a separate file with restricted permissions. '
                 'Changes apply on next connection.</div></form>')
        
        return "\n".join(h)
    
    def render_add_form_fields(self, form_values: dict) -> str:
        fv = dict(self._default_form_values(), **form_values)
        v = lambda k, d="": e(fv.get(k, d))
        
        dh1 = _dh_boxes("p1_dh", [IPSEC_DH[x] for x in re.split(r"[\s,;]+", fv.get("p1_dh", "")) if x in IPSEC_DH])
        dh2 = _dh_boxes("p2_dh", [IPSEC_DH[x] for x in re.split(r"[\s,;]+", fv.get("p2_dh", "")) if x in IPSEC_DH])
        
        return f'''<fieldset class="ft" data-type="ipsec">
<label>Description<br><input name="description" value="{v("description")}"></label>
<label>Pre-Shared Key (optional: can be entered later)<br><input name="psk" type="password" value="" autocomplete="new-password"></label>
<details class="sub"><summary>Advanced IPsec Settings (defaults work for most FortiGate setups)</summary>
{self._render_advanced_fields(fv, dh1, dh2, fv.get("p2_pfs") in ("1", "on", "true"))}
</details></fieldset>'''
    
    def _default_form_values(self) -> dict:
        d = IPSEC_DEFAULT
        num = {v: k for k, v in IPSEC_DH.items()}
        return {
            "ike_version": str(d["ike_version"]),
            "mode": "aggressive",
            "p1_pairs": "\n".join(d["phase1"]["proposals"]),
            "p1_dh": ",".join(num[x] for x in d["phase1"]["dh"]),
            "p1_rekey": d["phase1"]["rekey_time"],
            "p2_pairs": "\n".join(d["phase2"]["proposals"]),
            "p2_pfs": "1",
            "p2_dh": ",".join(num[x] for x in d["phase2"]["dh"]),
            "p2_rekey": d["phase2"]["rekey_time"],
            "local_id": "",
            "nat_t": "auto",
            "dpd": str(d["dpd_delay"]),
            "remote_ts": d["remote_ts"],
        }
    
    def _ipsec_values(self, client: dict) -> dict:
        """Extract form field values from client config."""
        i = client.get("ipsec") or {}
        p1, p2 = i.get("phase1", {}), i.get("phase2", {})
        return {
            "ike_version": str(i.get("ike_version", 1)),
            "mode": "aggressive" if i.get("aggressive") else "main",
            "p1_pairs": "\n".join(p1.get("proposals", [])),
            "p1_rekey": p1.get("rekey_time", ""),
            "p2_pairs": "\n".join(p2.get("proposals", [])),
            "p2_rekey": p2.get("rekey_time", ""),
            "local_id": i.get("local_id", ""),
            "nat_t": i.get("nat_t", "auto"),
            "dpd": str(i.get("dpd_delay", 0)),
            "remote_ts": i.get("remote_ts", "0.0.0.0/0"),
        }
    
    def _render_advanced_fields(self, v: dict, dh1: str, dh2: str, pfs: bool) -> str:
        """Render advanced IPsec settings fields."""
        g = lambda k: e(v.get(k, ""))
        sel = lambda k, val: " selected" if v.get(k) == val else ""
        
        return f'''<label>IKE Version<br><select name="ike_version">
<option value="1"{sel("ike_version","1")}>IKE v1</option>
<option value="2"{sel("ike_version","2")}>IKE v2</option></select></label>
<div class="muted">IKE v1: PSK + XAuth. IKE v2: PSK + EAP.</div>
<label>Mode<br><select name="mode">
<option value="main"{sel("mode","main")}>Main</option>
<option value="aggressive"{sel("mode","aggressive")}>Aggressive</option></select></label>
<div class="muted">Mode applies only to IKE v1.</div>
<h3>Phase 1 Proposals</h3>
<label>Encryption and authentication (one per line: cipher-hash, e.g., aes128-sha1)<br>
<textarea name="p1_pairs" rows="3">{g("p1_pairs")}</textarea></label>
<div>Diffie-Hellman groups: {dh1}</div>
<label>Key lifetime (e.g., 23h, 86400s)<br><input name="p1_rekey" value="{g("p1_rekey")}" style="width:120px"></label>
<h3>Phase 2 Proposals</h3>
<label>Encryption and authentication (one per line)<br>
<textarea name="p2_pairs" rows="3">{g("p2_pairs")}</textarea></label>
<label><input type="checkbox" name="p2_pfs" value="1"{" checked" if pfs else ""}> Enable PFS (Perfect Forward Secrecy)</label>
<div>DH groups for PFS: {dh2}</div>
<label>Key lifetime (e.g., 11h, 39600s)<br><input name="p2_rekey" value="{g("p2_rekey")}" style="width:120px"></label>
<h3>Other</h3>
<label>Local ID (optional; empty = send our IP)<br><input name="local_id" value="{g("local_id")}"></label>
<label>NAT traversal<br><select name="nat_t">
<option value="auto"{sel("nat_t","auto")}>Auto (enable if needed)</option>
<option value="always"{sel("nat_t","always")}>Always (force UDP encapsulation)</option></select></label>
<label>Dead Peer Detection interval in seconds (0 = disabled)<br><input name="dpd" value="{g("dpd")}" inputmode="numeric" style="width:100px"></label>
<label>Traffic selectors (comma-separated; 0.0.0.0/0 = all traffic)<br><input name="remote_ts" value="{g("remote_ts")}"></label>'''


DriverRegistry.register(IpsecDriver())
