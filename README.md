**English** | [Русский](README.ru.md)

# KVN-HUB

**K**eep **V**PN **N**etwork Hub - A self-hosted VPN gateway manager for accessing multiple corporate VPNs from a single LAN.

## Overview

KVN-HUB solves a common problem: accessing resources on multiple corporate VPNs simultaneously from Windows workstations, without installing VPN clients on each machine or dealing with routing conflicts.

### How It Works

```
+-------------------+     +----------------------------------------------------+
|  Windows PC       |     |  KVN-HUB Server (Linux)                            |
|                   |     |                                                    |
|  +-----------+    |     |  +---------+    +-----------------------------+    |
|  | kvn-tray  |<---+-----+->|  Panel  |    |  VPN Containers             |    |
|  | (routes)  |    |     |  |  :8080  |    |                             |    |
|  +-----------+    |     |  +----+----+    |  +-------+ +-------+        |    |
|                   |     |       |         |  | IPsec | | Kerio | ...    |    |
|  DNS queries      |     |       V         |  |       | |       |        |    |
|  for VPN          |     |  +---------+    |  +---+---+ +---+---+        |    |
|  domains     -----+-----+->|  DNS    |    |      |         |            |    |
|                   |     |  |  :53    |----+------+---------+------------+    |
|  Traffic to       |     |  +---------+    |                             |    |
|  fake IPs    -----+-----+-----------------+--> Corporate Networks       |    |
|  (100.64.x.x)     |     |                 |                             |    |
+-------------------+     +----------------------------------------------------+
```

1. **DNS Interception**: Corporate domain queries go to KVN-HUB's DNS server
2. **Fake IP Assignment**: Each resource gets a unique IP from the 100.64.0.0/10 range
3. **Route-Based Forwarding**: Traffic to fake IPs routes to the appropriate VPN container
4. **NAT Translation**: Container translates fake IP back to real IP and forwards via VPN

### Features

- **Multiple VPN Types**: IPsec/IKEv1/IKEv2, Kerio Control, Cisco AnyConnect, OpenConnect
- **Web Management Panel**: Add, configure, enable/disable VPNs via browser
- **Windows Integration**: System tray app auto-configures DNS and routes
- **Pluggable Architecture**: Easy to add new VPN drivers
- **Zero Windows Admin**: No VPN software installation on workstations
- **Containerized**: Each VPN runs in isolated Docker container

### Screenshots

**Dashboard** - Overview of all configured VPN clients with status and controls:

![Dashboard](docs/screenshots/dashboard.png)

**Add Client** - Form for creating new VPN connections:

![Add Client](docs/screenshots/add-client.png)

**Windows Client** - System tray menu showing VPN connection status and controls:

![Windows Client](docs/screenshots/windows-tray.png)

## Quick Start

### Requirements

- Linux server (Ubuntu 22.04+ recommended)
- Docker and Docker Compose v2
- Root/sudo access
- Static IP on local network

### Running in a Virtual Machine

The Linux server does not need separate hardware: it is convenient to run it in a VM (Hyper-V, VMware, VirtualBox, Proxmox, etc.), including on the same Windows PC you work on. The VPN clients stay isolated from Windows, and the VM is easy to snapshot, back up or move.

| Parameter | Minimum |
|-----------|---------|
| CPU | 2 vCPU |
| RAM | 2 GB |
| Disk | 20 GB |
| OS | Ubuntu Server 22.04+ (no desktop needed) |
| Architecture | x86_64 (the proprietary Kerio and Cisco clients are x86_64 builds) |
| Network | One adapter with a static IP |

Reference data from a real installation: a VM with 2 vCPU and 2 GB RAM running 3 VPN containers uses about 0.6 GB of RAM and about 7 GB of disk, with almost no CPU load when idle. Heavy traffic or many VPNs may need more CPU and RAM.

If other PCs on the LAN will use the hub, use a bridged adapter (an External switch in Hyper-V). If only the host PC uses it, an internal network with NAT is enough, as long as the VM has internet access and a static IP reachable from the host.

Tip: enable automatic VM start with the host, so VPNs are available after a reboot.

### Installation

```bash
# Clone the repository
git clone https://github.com/Mikuslas/kvn-hub.git
cd kvn-hub

# Run installer (auto-detects host IP)
sudo ./install.sh

# Or specify IP manually
sudo ./install.sh --host-ip 192.168.1.10
```

### Configuration

1. Open `http://YOUR_SERVER_IP:8080` in your browser
2. Click "Add Client" and select VPN type
3. Enter connection details and save
4. Click "Enable" to start the VPN

### Installing the Windows Client

1. Copy `kvn-setup.ps1` and `kvn-tray.ps1` from the `pc/` folder to `%USERPROFILE%\Documents\kvn` on the Windows PC.
2. Run `kvn-setup.ps1` **once** as Administrator:

```powershell
powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\Documents\kvn\kvn-setup.ps1" -HubHost 192.168.1.10
```

The installer:

- Creates `kvn-config.json` with the hub host/port settings
- Registers a `kvn-tray` Task Scheduler task that starts at logon with elevated rights
- Starts the tray app immediately

#### Parameters

| Parameter | Required | Default | Description |
|-----------|----------|---------|-------------|
| `-HubHost` | Yes (for install) | — | IP address of the `kvn-hub` server |
| `-HubPort` | No | `8080` | Web panel / API port |
| `-Uninstall` | No | — | Uninstalls `kvn-tray` (see below) |

Example with a custom panel port:

```powershell
powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\Documents\kvn\kvn-setup.ps1" -HubHost 192.168.1.10 -HubPort 8080
```

#### Uninstalling

```powershell
powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\Documents\kvn\kvn-setup.ps1" -Uninstall
```

This stops `kvn-tray`, removes the scheduled task, cleans up NRPT rules and routes, and deletes `kvn-config.json`. The `Documents\kvn` folder itself is left intact and can be deleted manually.

The system tray icon shows VPN status:
- 🟢 Green: All enabled VPNs connected
- 🟡 Yellow: Some VPNs connected
- 🔴 Red: No VPNs connected
- ⚫ Grey: No VPNs enabled or server unreachable

## Architecture

### Directory Structure

```
kvn-hub/
├── panel/              # Web management panel
│   ├── app.py          # Main application
│   └── drivers/        # Pluggable VPN drivers
│       ├── base.py     # Driver interface and registry
│       ├── ipsec.py    # IPsec/IKE driver
│       ├── kerio.py    # Kerio Control driver
│       ├── cisco.py    # Cisco AnyConnect driver
│       └── openconnect.py  # OpenConnect driver
├── dns/                # DNS server with fake IP assignment
│   └── kvn-dns.py
├── images/             # Docker images for VPN clients
│   ├── ipsec/          # strongSwan-based IPsec
│   ├── kerio/          # Kerio Control VPN client
│   ├── cisco/          # Cisco AnyConnect client
│   └── openconnect/    # OpenConnect client
├── pc/                 # Windows client scripts
│   ├── kvn-setup.ps1   # Installation script
│   └── kvn-tray.ps1    # System tray application
├── compose.yaml        # Docker Compose configuration
└── install.sh          # Installation script
```

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `KVN_HOST_IP` | (required) | Server's IP address |
| `KVN_PORT` | `8080` | Panel web port |
| `KVN_DIR` | `/opt/kvn` | Data directory |

### IP Address Ranges

KVN-HUB uses the **Carrier-Grade NAT** range (100.64.0.0/10) for fake IPs:
- Each VPN client gets a /16 pool (e.g., 100.65.0.0/16)
- Pools are automatically assigned and don't conflict with real networks
- Maximum 64 VPN clients (100.64.x.x through 100.127.x.x)

## Supported VPN Types

### IPsec (IKEv1/IKEv2)
- Uses strongSwan
- Supports PSK + XAUTH, PSK + EAP, certificates
- Compatible with FortiGate, pfSense, MikroTik, etc.

### Kerio Control
- Requires proprietary Kerio VPN client .deb package
- Place installer in `images/kerio/` before building

### Cisco AnyConnect
- Requires official Cisco installer .sh file
- Place installer in `images/cisco/` before building
- Supports IKEv2 with certificates

### OpenConnect
- Open-source, AnyConnect-compatible
- No proprietary software required
- Supports most AnyConnect servers

## Security Considerations

- **Network Segmentation**: Deploy KVN-HUB on a dedicated server
- **Firewall**: Only expose port 8080 to trusted networks
- **No Authentication**: The panel has no login by default
- **VPN Credentials**: Stored in `/opt/kvn/clients/` as JSON
- **Certificates**: Handle with care, same security as original files

## Troubleshooting

### VPN Won't Connect
```bash
# Check container logs
docker logs kvn-CLIENT_ID

# Manual control
docker exec -it kvn-CLIENT_ID kvn-ctl status
docker exec -it kvn-CLIENT_ID kvn-ctl connect
```

### DNS Not Working
```bash
# Test DNS resolution
dig @YOUR_SERVER_IP vpn-domain.example.com

# Check DNS service
journalctl -u kvn-dns
```

### Windows Routes Missing
```powershell
# View current routes
Get-NetRoute -NextHop YOUR_SERVER_IP

# View NRPT rules
Get-DnsClientNrptRule | Where-Object { $_.Comment -eq "kvn" }

# Force refresh
& "$env:USERPROFILE\Documents\kvn\kvn-tray.ps1" -Cleanup
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

See [docs/DRIVERS.md](docs/DRIVERS.md) for:
- VPN driver interface documentation
- Container control script (`kvn-ctl`) contract
- Code style and testing guidelines

## License

MIT License - see [LICENSE](LICENSE) for details.

## Acknowledgments

- [strongSwan](https://www.strongswan.org/) - IPsec implementation
- [OpenConnect](https://www.infradead.org/openconnect/) - VPN client
