"""Base VPN driver interface for kvn-hub.

All VPN drivers must inherit from VpnDriver and implement the required methods.
This provides a clean, extensible architecture for adding new VPN types.
"""
from abc import ABC, abstractmethod
from typing import Any


class VpnDriver(ABC):
    """Abstract base class for VPN drivers.
    
    Each driver provides:
    - Metadata (id, label, description, Docker image, proprietary notes)
    - Docker container specification (image, capabilities, devices, mounts, env)
    - Client configuration creation/validation/update
    - Web UI form rendering
    - Connect modal auth fields
    - Optional driver-specific actions (e.g., certificate management)
    """
    
    @property
    @abstractmethod
    def id(self) -> str:
        """Unique driver identifier (e.g., 'kerio', 'ipsec', 'cisco')."""
        pass
    
    @property
    @abstractmethod
    def label(self) -> str:
        """Human-readable label for the driver (e.g., 'Kerio Control VPN')."""
        pass
    
    @property
    def description(self) -> str:
        """Optional longer description of the VPN type."""
        return ""
    
    @property
    @abstractmethod
    def image(self) -> str:
        """Docker image name (e.g., 'kvn-kerio:local')."""
        pass
    
    @property
    def proprietary_note(self) -> str:
        """Note about proprietary components, if any."""
        return ""
    
    @property
    @abstractmethod
    def auth_fields(self) -> list[str]:
        """Default authentication fields for connect dialog.
        
        Common fields: 'user', 'password', 'psk', 'otp'
        """
        pass
    
    @abstractmethod
    def container_spec(self, client: dict) -> dict:
        """Return Docker container specification.
        
        Returns a dict with keys:
        - image: str - Docker image name
        - cap_add: list[str] - Linux capabilities to add
        - devices: list[str] - Devices to mount (e.g., '/dev/net/tun')
        - sysctls: dict[str, str] - Sysctl settings
        - tmpfs: dict[str, str] - tmpfs mounts
        """
        pass
    
    @abstractmethod
    def create_client(self, form: dict, files: dict, clients: list) -> tuple[dict | None, str]:
        """Create a new client configuration.
        
        Args:
            form: Form data from web UI
            files: Uploaded files (for Cisco profile/certs)
            clients: Existing clients (for uniqueness checks)
        
        Returns:
            (client_data, error_message)
            client_data is None if validation failed
        """
        pass
    
    @abstractmethod
    def validate_config(self, client: dict) -> str:
        """Validate client configuration.
        
        Returns error message or empty string if valid.
        """
        pass
    
    @abstractmethod
    def save_settings(self, client: dict, form: dict, files: dict) -> str:
        """Save updated settings for a client.
        
        Returns error message or empty string on success.
        """
        pass
    
    @abstractmethod
    def render_settings_form(self, client: dict, pending_data: dict | None = None) -> str:
        """Render HTML form for driver-specific settings.
        
        Args:
            client: Client configuration
            pending_data: Optional pending data (e.g., fetched fingerprint for Kerio)
        
        Returns HTML string.
        """
        pass
    
    @abstractmethod
    def render_add_form_fields(self, form_values: dict) -> str:
        """Render HTML form fields for 'Add client' dialog.
        
        Args:
            form_values: Previously entered values (for error recovery)
        
        Returns HTML string with fieldset elements.
        """
        pass
    
    def get_connect_fields(self, client: dict) -> list[str]:
        """Get authentication fields for connect dialog.
        
        Can be overridden to customize based on client config.
        """
        return client.get("auth_fields") or self.auth_fields
    
    def needs_psk(self, client: dict) -> bool:
        """Whether this client needs a pre-shared key."""
        return "psk" in self.get_connect_fields(client)
    
    def needs_otp(self, client: dict) -> bool:
        """Whether this client needs OTP/2FA."""
        return "otp" in self.get_connect_fields(client)
    
    def needs_group(self, client: dict) -> bool:
        """Whether this client needs an authentication group."""
        return False
    
    def get_server(self, client: dict) -> str:
        """Get the VPN server address from client config."""
        return ""
    
    def get_vpn_text(self, client: dict) -> str:
        """Get display text for VPN type."""
        return self.label
    
    def handle_action(self, client: dict, action: str, form: dict) -> tuple[bool, str]:
        """Handle driver-specific actions.
        
        Args:
            client: Client configuration
            action: Action name (e.g., 'kerio-fp' for fetch fingerprint)
            form: Form data
        
        Returns (success, message)
        """
        return False, "Unknown action"
    
    def on_client_created(self, client: dict) -> str:
        """Called after client is created. Returns error or empty string."""
        return ""
    
    def is_deletable(self, client: dict) -> bool:
        """Whether the client can be deleted via the panel."""
        return client.get("managed") is True


class DriverRegistry:
    """Registry for VPN drivers.
    
    Drivers are auto-discovered from the drivers package.
    """
    
    _drivers: dict[str, VpnDriver] = {}
    
    @classmethod
    def register(cls, driver: VpnDriver) -> None:
        """Register a driver instance."""
        cls._drivers[driver.id] = driver
    
    @classmethod
    def get(cls, driver_id: str) -> VpnDriver | None:
        """Get driver by ID."""
        return cls._drivers.get(driver_id)
    
    @classmethod
    def get_for_client(cls, client: dict) -> VpnDriver | None:
        """Get driver for a client configuration."""
        client_type = client.get("type")
        if client_type:
            return cls.get(client_type)
        return None
    
    @classmethod
    def all(cls) -> list[VpnDriver]:
        """Get all registered drivers."""
        return list(cls._drivers.values())
    
    @classmethod
    def available_types(cls) -> list[str]:
        """Get list of available driver IDs."""
        return list(cls._drivers.keys())
