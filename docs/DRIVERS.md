# Contributing to KVN-HUB

## Overview

KVN-HUB uses a pluggable driver architecture for VPN types. Each VPN type is implemented as a driver that handles:
- Configuration UI (forms for adding/editing clients)
- Docker container specification
- Client data persistence

## VPN Driver Interface

### Location

Drivers are located in `panel/drivers/`. Each driver is a Python module that:
1. Imports the base classes from `base.py`
2. Implements a driver class extending `VpnDriver`
3. Registers itself with `DriverRegistry.register()`

### Base Class: `VpnDriver`

```python
from abc import ABC, abstractmethod
from typing import Dict, List, Any, Optional, Tuple

class VpnDriver(ABC):
    """Base class for VPN drivers."""
    
    @property
    @abstractmethod
    def id(self) -> str:
        """Unique identifier for this driver (e.g., 'ipsec', 'kerio')."""
        pass
    
    @property
    @abstractmethod
    def label(self) -> str:
        """Human-readable name shown in UI."""
        pass
    
    @property
    @abstractmethod
    def image(self) -> str:
        """Docker image name for this VPN type."""
        pass
    
    @property
    @abstractmethod
    def auth_fields(self) -> List[str]:
        """List of field names containing sensitive credentials."""
        pass
    
    @abstractmethod
    def container_spec(self, client: Dict[str, Any]) -> Dict[str, Any]:
        """
        Return Docker container creation parameters.
        
        Args:
            client: Client configuration dictionary
            
        Returns:
            Dictionary with keys: name, image, network_mode, cap_add,
            volumes, environment, etc.
        """
        pass
    
    @abstractmethod
    def create_client(self, form: Dict[str, str], client_id: str) -> Dict[str, Any]:
        """
        Create client config from form submission.
        
        Args:
            form: Form data from POST request
            client_id: Unique identifier for this client
            
        Returns:
            Client configuration dictionary
        """
        pass
    
    def validate_config(self, client: Dict[str, Any]) -> Tuple[bool, str]:
        """
        Validate client configuration.
        
        Returns:
            Tuple of (is_valid, error_message)
        """
        return True, ""
    
    def save_settings(self, client: Dict[str, Any], form: Dict[str, str]) -> Dict[str, Any]:
        """
        Update client config from settings form.
        
        Args:
            client: Existing client configuration
            form: Form data from POST request
            
        Returns:
            Updated client configuration
        """
        return client
    
    def render_settings_form(self, client: Dict[str, Any]) -> str:
        """
        Render HTML form for editing client settings.
        
        Returns:
            HTML string for settings form fields
        """
        return ""
    
    def render_add_form_fields(self) -> str:
        """
        Render HTML form fields for adding a new client.
        
        Returns:
            HTML string for add form fields
        """
        return ""
```

### Driver Registry

Drivers register themselves at module load time:

```python
from .base import VpnDriver, DriverRegistry

class MyVpnDriver(VpnDriver):
    # ... implementation ...
    pass

# Register at module load
DriverRegistry.register(MyVpnDriver())
```

The registry provides:
- `get(driver_id)` - Get driver by ID
- `get_for_client(client)` - Get driver for a client config
- `all()` - List all registered drivers

### Auto-Discovery

The `panel/drivers/__init__.py` module automatically imports all driver modules in the package. To add a new driver:

1. Create `panel/drivers/mydriver.py`
2. Implement the `VpnDriver` interface
3. Call `DriverRegistry.register()` at module level
4. The driver will be auto-discovered on panel startup

## Container Control Script: `kvn-ctl`

Each VPN container must include a `/kvn-ctl` script that the panel calls to manage the tunnel.

### Contract

```bash
/kvn-ctl <command>

Commands:
  up      - Establish VPN tunnel (foreground, blocks until connected or fails)
  down    - Disconnect VPN tunnel
  status  - Print tunnel status to stdout

Exit codes:
  0 - Success / connected (for status)
  1 - Error / disconnected (for status)
```

### Environment Variables

The panel passes configuration via environment:

| Variable | Description |
|----------|-------------|
| `VPN_HOST` | VPN server hostname/IP |
| `VPN_USER` | Username (if applicable) |
| `VPN_PASSWORD` | Password (if applicable) |
| `VPN_*` | Driver-specific variables |

### Status Output

The `status` command should output a simple status indicator:
- Exit code 0 + any output = connected
- Exit code 1 + any output = disconnected/error

### Example `kvn-ctl`

```python
#!/usr/bin/env python3
"""kvn-ctl for MyVPN"""

import os
import sys
import subprocess

def up():
    """Establish VPN connection."""
    host = os.environ.get("VPN_HOST")
    user = os.environ.get("VPN_USER")
    password = os.environ.get("VPN_PASSWORD")
    
    # Connect logic here
    result = subprocess.run(["myvpn", "connect", host, "-u", user], 
                           input=password.encode())
    return result.returncode

def down():
    """Disconnect VPN."""
    subprocess.run(["myvpn", "disconnect"])
    return 0

def status():
    """Check connection status."""
    result = subprocess.run(["myvpn", "status"], capture_output=True, text=True)
    if "Connected" in result.stdout:
        print("connected")
        return 0
    print("disconnected")
    return 1

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: kvn-ctl <up|down|status>")
        sys.exit(1)
    
    cmd = sys.argv[1]
    if cmd == "up":
        sys.exit(up())
    elif cmd == "down":
        sys.exit(down())
    elif cmd == "status":
        sys.exit(status())
    else:
        print(f"Unknown command: {cmd}")
        sys.exit(1)
```

## Docker Image Requirements

### Dockerfile

```dockerfile
FROM ubuntu:24.04

# Install VPN client and dependencies
RUN apt-get update && apt-get install -y \
    your-vpn-client \
    python3 \
    && rm -rf /var/lib/apt/lists/*

# Copy control script
COPY kvn-ctl /kvn-ctl
RUN chmod +x /kvn-ctl

# Keep container running
CMD ["tail", "-f", "/dev/null"]
```

### Network Mode

Containers typically use `network_mode: host` to access the host's network stack and iptables.

### Capabilities

Most VPN containers need:
```yaml
cap_add:
  - NET_ADMIN
  - SYS_ADMIN
```

### Volumes

Mount the data directory for certificates and persistent state:
```yaml
volumes:
  - /opt/kvn/panel/clients/CLIENT_ID:/data
```

## Code Style

- Python 3.9+ compatible
- Standard library only (no pip dependencies)
- Type hints encouraged
- Docstrings for public methods
- Unix line endings (LF)

## Testing

Run tests with:
```bash
python -m pytest tests/
```

Or using unittest:
```bash
python -m unittest discover tests/
```

### Writing Tests

```python
import unittest
from panel.drivers.base import DriverRegistry
from panel.drivers.mydriver import MyVpnDriver

class TestMyVpnDriver(unittest.TestCase):
    def setUp(self):
        self.driver = MyVpnDriver()
    
    def test_id(self):
        self.assertEqual(self.driver.id, "myvpn")
    
    def test_create_client(self):
        form = {"title": "Test", "host": "vpn.example.com"}
        client = self.driver.create_client(form, "test-123")
        self.assertEqual(client["host"], "vpn.example.com")
```

## Submitting Changes

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Run tests
5. Submit a pull request

For new VPN drivers:
- Include documentation in the driver module
- Add a README in the image directory
- Test with actual VPN server if possible
