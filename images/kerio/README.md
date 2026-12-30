# Kerio Control VPN Container

This container runs the official Kerio Control VPN client for Linux.

## Proprietary Software Notice

The Kerio Control VPN client (`kvpncsvc`) is **proprietary software** owned by GFI Software.
It is **NOT included** in this repository.

## Building the Image

1. Download the Kerio Control VPN client for Linux from the official Kerio website:
   - https://www.kerio.com/support/kerio-control/vpn-client
   - Or directly: `https://cdn.kerio.com/dwn/control/control-X.X.X-XXXX/kerio-control-vpnclient-X.X.X-XXXX-linux-amd64.deb`

2. Place the `.deb` file in this directory:
   ```bash
   cp ~/Downloads/kerio-control-vpnclient-*.deb images/kerio/
   ```

3. Update the `KERIO_DEB` and `KERIO_SHA256` arguments in the Dockerfile if using a different version.

4. Build the image:
   ```bash
   docker build -t kvn-kerio:local images/kerio/
   ```

## Verifying the Package

Always verify the checksum of the downloaded package:
```bash
sha256sum kerio-control-vpnclient-*.deb
```

Compare with the `KERIO_SHA256` value in the Dockerfile.

## License

Using this container requires a valid Kerio Control license.
See https://www.kerio.com/ for licensing information.
