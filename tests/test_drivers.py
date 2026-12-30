"""Tests for VPN driver architecture."""

import sys
import os
import unittest

# Add panel to path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'panel'))

from drivers.base import VpnDriver, DriverRegistry
from drivers import get_driver, get_driver_for_client, all_drivers

try:
    from .private_terms import load_private_terms, PRIVATE_TERMS_FILENAME
except ImportError:
    from private_terms import load_private_terms, PRIVATE_TERMS_FILENAME


class TestDriverRegistry(unittest.TestCase):
    """Test the driver registry functionality."""
    
    def test_all_drivers_returns_list(self):
        """Registry should return a list of drivers."""
        drivers = all_drivers()
        self.assertIsInstance(drivers, list)
    
    def test_all_drivers_not_empty(self):
        """Registry should have at least one driver."""
        drivers = all_drivers()
        self.assertGreater(len(drivers), 0)
    
    def test_each_driver_has_required_properties(self):
        """Each driver must implement required properties."""
        for driver in all_drivers():
            with self.subTest(driver=driver.id):
                # Required properties
                self.assertIsInstance(driver.id, str)
                self.assertGreater(len(driver.id), 0)
                
                self.assertIsInstance(driver.label, str)
                self.assertGreater(len(driver.label), 0)
                
                self.assertIsInstance(driver.image, str)
                self.assertGreater(len(driver.image), 0)
                
                self.assertIsInstance(driver.auth_fields, list)
    
    def test_get_driver_by_id(self):
        """Should retrieve driver by ID."""
        drivers = all_drivers()
        if drivers:
            first_driver = drivers[0]
            retrieved = get_driver(first_driver.id)
            self.assertEqual(retrieved.id, first_driver.id)
    
    def test_get_driver_invalid_id_returns_none(self):
        """Should return None for invalid driver ID."""
        driver = get_driver("nonexistent_driver_xyz")
        self.assertIsNone(driver)
    
    def test_get_driver_for_client(self):
        """Should retrieve driver based on client config."""
        drivers = all_drivers()
        if drivers:
            # Create a minimal valid client - uses "type" key, not "driver"
            client = {
                "id": "test",
                "type": drivers[0].id,
                "title": "Test",
                "host": "test.example.com"
            }
            retrieved = get_driver_for_client(client)
            self.assertIsNotNone(retrieved)
            self.assertEqual(retrieved.id, drivers[0].id)


class TestIPsecDriver(unittest.TestCase):
    """Test the IPsec driver."""
    
    def setUp(self):
        self.driver = get_driver("ipsec")
        if self.driver is None:
            self.skipTest("IPsec driver not available")
    
    def test_driver_id(self):
        """IPsec driver should have correct ID."""
        self.assertEqual(self.driver.id, "ipsec")
    
    def test_driver_image(self):
        """IPsec driver should use kvn-ipsec image."""
        self.assertTrue(self.driver.image.startswith("kvn-ipsec"))
    
    def test_auth_fields(self):
        """IPsec driver should mark sensitive fields."""
        self.assertIn("psk", self.driver.auth_fields)
        self.assertIn("password", self.driver.auth_fields)
    
    def test_container_spec(self):
        """Should generate valid container specification."""
        client = {
            "id": "test-001",
            "driver": "ipsec",
            "host": "vpn.example.com",
            "username": "testuser",
            "password": "testpass",
            "psk": "sharedsecret",
            "ike_version": "2"
        }
        spec = self.driver.container_spec(client)
        
        self.assertTrue(spec["image"].startswith("kvn-ipsec"))
        self.assertIn("NET_ADMIN", spec.get("cap_add", []))


class TestKerioDriver(unittest.TestCase):
    """Test the Kerio driver."""
    
    def setUp(self):
        self.driver = get_driver("kerio")
        if self.driver is None:
            self.skipTest("Kerio driver not available")
    
    def test_driver_id(self):
        """Kerio driver should have correct ID."""
        self.assertEqual(self.driver.id, "kerio")
    
    def test_driver_image(self):
        """Kerio driver should use kvn-kerio image."""
        self.assertTrue(self.driver.image.startswith("kvn-kerio"))
    
    def test_auth_fields(self):
        """Kerio driver should mark password as sensitive."""
        self.assertIn("password", self.driver.auth_fields)
    
    def test_container_spec(self):
        """Should generate valid container specification."""
        client = {
            "id": "kerio-001",
            "driver": "kerio",
            "host": "kerio.example.com",
            "username": "testuser",
            "password": "testpass"
        }
        spec = self.driver.container_spec(client)
        
        self.assertTrue(spec["image"].startswith("kvn-kerio"))
        self.assertIn("NET_ADMIN", spec.get("cap_add", []))


class TestCiscoDriver(unittest.TestCase):
    """Test the Cisco AnyConnect driver."""
    
    def setUp(self):
        self.driver = get_driver("cisco")
        if self.driver is None:
            self.skipTest("Cisco driver not available")
    
    def test_driver_id(self):
        """Cisco driver should have correct ID."""
        self.assertEqual(self.driver.id, "cisco")
    
    def test_driver_image(self):
        """Cisco driver should use kvn-cisco image."""
        self.assertTrue(self.driver.image.startswith("kvn-cisco"))
    
    def test_auth_fields(self):
        """Cisco driver should mark sensitive fields."""
        # At minimum password should be marked
        auth = self.driver.auth_fields
        self.assertTrue(len(auth) > 0)
    
    def test_container_spec(self):
        """Should generate valid container specification."""
        client = {
            "id": "cisco-001",
            "driver": "cisco",
            "host": "cisco.example.com",
            "username": "testuser",
            "password": "testpass"
        }
        spec = self.driver.container_spec(client)
        
        self.assertTrue(spec["image"].startswith("kvn-cisco"))
        self.assertIn("NET_ADMIN", spec.get("cap_add", []))


class TestOpenConnectDriver(unittest.TestCase):
    """Test the OpenConnect driver."""
    
    def setUp(self):
        # OpenConnect driver may be registered as "anyconnect" or "openconnect"
        self.driver = get_driver("anyconnect") or get_driver("openconnect")
        if self.driver is None:
            self.skipTest("OpenConnect driver not available")
    
    def test_driver_id(self):
        """OpenConnect driver should have an ID."""
        self.assertIn(self.driver.id, ["openconnect", "anyconnect"])
    
    def test_driver_image(self):
        """OpenConnect driver should use kvn-openconnect image."""
        self.assertTrue(self.driver.image.startswith("kvn-openconnect"))
    
    def test_container_spec(self):
        """Should generate valid container specification."""
        client = {
            "id": "oc-001",
            "driver": self.driver.id,
            "host": "oc.example.com"
        }
        spec = self.driver.container_spec(client)
        
        self.assertTrue(spec["image"].startswith("kvn-openconnect"))
        self.assertIn("NET_ADMIN", spec.get("cap_add", []))


class TestDriverValidation(unittest.TestCase):
    """Test driver validation methods."""
    
    def test_validate_config_method_exists(self):
        """All drivers should have validate_config method."""
        for driver in all_drivers():
            with self.subTest(driver=driver.id):
                self.assertTrue(hasattr(driver, 'validate_config'))
                self.assertTrue(callable(getattr(driver, 'validate_config')))


class TestNoPersonalReferences(unittest.TestCase):
    """Ensure no private terms from .private-terms exist in driver code."""

    def test_no_private_terms_in_drivers(self):
        """Driver source should not contain terms from .private-terms."""
        terms = load_private_terms()
        if terms is None:
            self.skipTest(
                f"{PRIVATE_TERMS_FILENAME} not found; "
                "skipping private-term driver checks"
            )

        drivers_dir = os.path.join(os.path.dirname(__file__), "..", "panel", "drivers")
        violations = []

        for filename in os.listdir(drivers_dir):
            if not filename.endswith(".py"):
                continue
            filepath = os.path.join(drivers_dir, filename)
            with open(filepath, "r", encoding="utf-8") as fh:
                lines = fh.readlines()

            for term in terms:
                needle = term.lower()
                for lineno, line in enumerate(lines, 1):
                    if needle in line.lower():
                        # Record location only — never include the term in the message.
                        violations.append(f"{filename}:{lineno}")

        if violations:
            seen = set()
            unique = []
            for loc in violations:
                if loc not in seen:
                    seen.add(loc)
                    unique.append(loc)
            self.fail(
                "Forbidden term from .private-terms found in:\n"
                + "\n".join(unique[:20])
            )


if __name__ == "__main__":
    unittest.main()
