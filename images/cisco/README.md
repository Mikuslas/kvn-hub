# Cisco AnyConnect VPN Container

This container runs the official Cisco AnyConnect Secure Mobility Client for Linux.

## Proprietary Software Notice

The Cisco AnyConnect client is **proprietary software** owned by Cisco Systems.
It is **NOT included** in this repository.

## Building the Image

1. Download the Cisco AnyConnect Linux installer from your organization's Cisco portal
   or from Cisco.com (requires a Cisco account with appropriate entitlements):
   - Look for: `anyconnect-linux64-*.sh` (Core VPN or Full package)

2. Place the installer in this directory:
   ```bash
   cp ~/Downloads/anyconnect-linux64-4.10.07061-core-vpn-webdeploy-k9.sh images/cisco/
   ```

3. Build the image:
   ```bash
   docker build -t kvn-cisco:local images/cisco/
   ```

## Multi-Stage Build

This Dockerfile uses a multi-stage build:

1. **Stage 1 (gcc)**: Compiles `kvn_rename_shim.c` into `libkvn_rename.so`
2. **Stage 2 (ubuntu)**: Installs AnyConnect and copies the compiled shim

The shim (`libkvn_rename.so`) is an LD_PRELOAD library that works around
Docker bind-mount limitations when AnyConnect modifies `/etc/resolv.conf`.

## IKEv2 Support

This container is designed for IKEv2-based AnyConnect connections with:
- XML profiles for server configuration
- Client certificates (.pfx/.p12 or separate PEM files)
- 2FA/OTP support

## License

Using this container requires valid Cisco AnyConnect licensing.
See https://www.cisco.com/ for licensing information.
