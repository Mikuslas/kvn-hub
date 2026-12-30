"""OpenConnect VPN driver (Cisco AnyConnect-compatible via OpenConnect)."""
import html

from .base import VpnDriver, DriverRegistry


e = html.escape


class OpenConnectDriver(VpnDriver):
    """OpenConnect VPN driver for Cisco AnyConnect-compatible connections.
    
    This driver uses the open-source OpenConnect client instead of the official
    Cisco AnyConnect client. It's suitable for SSL-based AnyConnect connections
    that don't require IKEv2 or specific XML profiles.
    """
    
    @property
    def id(self) -> str:
        return "anyconnect"
    
    @property
    def label(self) -> str:
        return "OpenConnect (AnyConnect)"
    
    @property
    def description(self) -> str:
        return "Cisco AnyConnect-compatible VPN using the open-source OpenConnect client"
    
    @property
    def image(self) -> str:
        return "kvn-openconnect:local"
    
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
            "tmpfs": {"/run/kvn": "mode=0700,size=1m"},
        }
    
    def needs_group(self, client: dict) -> bool:
        return True
    
    def get_server(self, client: dict) -> str:
        return (client.get("openconnect") or {}).get("server") or client.get("gateway") or ""
    
    def _oc_conf(self, client: dict) -> dict:
        return client.get("openconnect") or {}
    
    def create_client(self, form: dict, files: dict, clients: list) -> tuple[dict | None, str]:
        return None, "OpenConnect clients must be configured manually on the server"
    
    def validate_config(self, client: dict) -> str:
        oc = self._oc_conf(client)
        if not oc.get("server"):
            return "No OpenConnect server configured"
        return ""
    
    def save_settings(self, client: dict, form: dict, files: dict) -> str:
        from ..app import valid_login, update_client_json
        
        user = form.get("user", [""])[0].strip()
        group = form.get("authgroup", [""])[0].strip()
        
        if user and not valid_login(user):
            return "Login contains invalid characters or exceeds 128 characters"
        
        def change(data):
            data["user"] = user
            data.setdefault("openconnect", {})["authgroup"] = group
        
        update_client_json(client, change)
        return ""
    
    def render_settings_form(self, client: dict, pending_data: dict | None = None) -> str:
        from ..app import saved_user, saved_group
        
        cid = e(client["id"])
        oc = self._oc_conf(client)
        
        h = [
            '<h3>OpenConnect Settings</h3>',
            f'<form method="post" action="/settings/{cid}" autocomplete="off">',
            '<div class="muted">OpenConnect clients are configured via client.json on the server.</div>',
            f'<label>Login<br><input name="user" value="{e(saved_user(client))}" placeholder="login"></label>',
            f'<label>Group<br><input name="authgroup" value="{e(saved_group(client))}" placeholder="e.g., Corp_VPN"></label>',
            '<button class="primary">Save</button>',
            '<div class="muted">Password is entered at connect time and not saved.</div></form>',
        ]
        
        if oc.get("server"):
            h.append(f'<div class="muted">Server: {e(oc["server"])}</div>')
        if oc.get("cert"):
            h.append(f'<div class="muted">Client certificate: {e(oc["cert"])}</div>')
        
        return "\n".join(h)
    
    def render_add_form_fields(self, form_values: dict) -> str:
        return '<fieldset class="ft" data-type="anyconnect" hidden disabled>' \
               '<div class="muted">OpenConnect clients must be configured manually.</div></fieldset>'
    
    def is_deletable(self, client: dict) -> bool:
        return False


DriverRegistry.register(OpenConnectDriver())
