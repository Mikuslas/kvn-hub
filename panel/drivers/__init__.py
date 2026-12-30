"""VPN driver registry with auto-discovery.

Drivers are automatically loaded from this package. To add a new VPN type:
1. Create panel/drivers/<type>.py
2. Define a class inheriting from VpnDriver
3. Register it with: DriverRegistry.register(YourDriver())

The driver will be automatically available in the panel.
"""
import importlib
import os
import sys

from .base import VpnDriver, DriverRegistry

__all__ = ["VpnDriver", "DriverRegistry", "get_driver", "get_driver_for_client", "all_drivers"]


def _discover_drivers():
    """Auto-discover and import driver modules."""
    drivers_dir = os.path.dirname(__file__)
    for filename in os.listdir(drivers_dir):
        if filename.endswith(".py") and filename not in ("__init__.py", "base.py"):
            module_name = filename[:-3]
            try:
                importlib.import_module(f".{module_name}", package=__name__)
            except ImportError as ex:
                print(f"Warning: Could not load driver {module_name}: {ex}", file=sys.stderr)


_discover_drivers()


def get_driver(driver_id: str) -> VpnDriver | None:
    """Get a driver by its ID."""
    return DriverRegistry.get(driver_id)


def get_driver_for_client(client: dict) -> VpnDriver | None:
    """Get the appropriate driver for a client configuration."""
    return DriverRegistry.get_for_client(client)


def all_drivers() -> list[VpnDriver]:
    """Get all registered drivers."""
    return DriverRegistry.all()
