#!/bin/bash
#
# KVN-HUB Installation Script
#
# Usage:
#   ./install.sh [OPTIONS]
#
# Options:
#   --host-ip <IP>     Host IP address (required unless auto-detected)
#   --port <PORT>      Panel port (default: 8080)
#   --dir <DIR>        Data directory (default: /opt/kvn)
#   --no-systemd       Skip systemd service installation
#   --no-build         Skip Docker image builds
#   --help             Show this help
#

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

info()  { echo -e "${GREEN}[INFO]${NC} $1"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
error() { echo -e "${RED}[ERROR]${NC} $1" >&2; exit 1; }

# Default values
KVN_DIR="/opt/kvn"
KVN_PORT="8080"
KVN_HOST_IP=""
INSTALL_SYSTEMD=true
BUILD_IMAGES=true

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --host-ip)
            KVN_HOST_IP="$2"
            shift 2
            ;;
        --port)
            KVN_PORT="$2"
            shift 2
            ;;
        --dir)
            KVN_DIR="$2"
            shift 2
            ;;
        --no-systemd)
            INSTALL_SYSTEMD=false
            shift
            ;;
        --no-build)
            BUILD_IMAGES=false
            shift
            ;;
        --help|-h)
            head -n 20 "$0" | tail -n 15
            exit 0
            ;;
        *)
            error "Unknown option: $1"
            ;;
    esac
done

# Detect host IP if not provided
if [[ -z "$KVN_HOST_IP" ]]; then
    KVN_HOST_IP=$(ip route get 1.1.1.1 2>/dev/null | grep -oP 'src \K\S+' || true)
    if [[ -z "$KVN_HOST_IP" ]]; then
        error "Could not detect host IP. Use --host-ip <IP> to specify."
    fi
    warn "Auto-detected host IP: $KVN_HOST_IP"
fi

# Validate IP format
if ! [[ "$KVN_HOST_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    error "Invalid IP address: $KVN_HOST_IP"
fi

# Check requirements
command -v docker >/dev/null 2>&1 || error "Docker is required but not installed."
docker compose version >/dev/null 2>&1 || error "Docker Compose v2 is required."

# Ensure running as root for directory creation
if [[ $EUID -ne 0 ]]; then
    warn "Not running as root. Some operations may fail."
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

info "Installing KVN-HUB..."
info "  Host IP:  $KVN_HOST_IP"
info "  Port:     $KVN_PORT"
info "  Data Dir: $KVN_DIR"

# Create data directories
info "Creating data directories..."
mkdir -p "$KVN_DIR"/{panel,dns,images}
mkdir -p "$KVN_DIR"/panel/clients

# Copy image directories for client containers
info "Copying image definitions..."
cp -r "$SCRIPT_DIR"/images/* "$KVN_DIR/images/" 2>/dev/null || true

# Create DNS config if not exists
if [[ ! -f "$KVN_DIR/dns/kvn-dns.json" ]]; then
    info "Creating DNS configuration..."
    cat > "$KVN_DIR/dns/kvn-dns.json" << EOF
{
    "bind": "$KVN_HOST_IP",
    "port": 53,
    "upstream": "8.8.8.8"
}
EOF
fi

# Create .env file
info "Creating environment file..."
cat > "$SCRIPT_DIR/.env" << EOF
KVN_HOST_IP=$KVN_HOST_IP
KVN_PORT=$KVN_PORT
KVN_DIR=$KVN_DIR
EOF

# Build Docker images
if [[ "$BUILD_IMAGES" == "true" ]]; then
    info "Building Docker images..."
    cd "$SCRIPT_DIR"
    docker compose build
    
    info "Building VPN client images..."
    for img in ipsec openconnect; do
        if [[ -d "$KVN_DIR/images/$img" ]]; then
            info "  Building kvn-$img..."
            docker build -t "kvn-$img" "$KVN_DIR/images/$img" 2>/dev/null || warn "Failed to build kvn-$img"
        fi
    done
    
    # Note: kerio and cisco require proprietary installers
    if [[ -d "$KVN_DIR/images/kerio" ]]; then
        if ls "$KVN_DIR/images/kerio/"*.deb >/dev/null 2>&1; then
            info "  Building kvn-kerio..."
            docker build -t "kvn-kerio" "$KVN_DIR/images/kerio" || warn "Failed to build kvn-kerio"
        else
            warn "  Skipping kvn-kerio (no .deb installer found)"
        fi
    fi
    
    if [[ -d "$KVN_DIR/images/cisco" ]]; then
        if ls "$KVN_DIR/images/cisco/"*.sh >/dev/null 2>&1; then
            info "  Building kvn-cisco..."
            docker build -t "kvn-cisco" "$KVN_DIR/images/cisco" || warn "Failed to build kvn-cisco"
        else
            warn "  Skipping kvn-cisco (no .sh installer found)"
        fi
    fi
fi

# Install systemd services
if [[ "$INSTALL_SYSTEMD" == "true" ]] && [[ -d /etc/systemd/system ]]; then
    info "Installing systemd services..."
    
    cat > /etc/systemd/system/kvn-panel.service << EOF
[Unit]
Description=KVN-HUB Panel
After=docker.service network-online.target
Requires=docker.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$SCRIPT_DIR
Environment=KVN_HOST_IP=$KVN_HOST_IP
Environment=KVN_PORT=$KVN_PORT
Environment=KVN_DIR=$KVN_DIR
ExecStartPre=/usr/bin/docker compose pull --ignore-pull-failures
ExecStart=/usr/bin/docker compose up --remove-orphans panel
ExecStop=/usr/bin/docker compose stop panel
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

    cat > /etc/systemd/system/kvn-dns.service << EOF
[Unit]
Description=KVN-HUB DNS Server
After=kvn-panel.service docker.service network-online.target
Requires=docker.service
Wants=kvn-panel.service network-online.target

[Service]
Type=simple
WorkingDirectory=$SCRIPT_DIR
Environment=KVN_HOST_IP=$KVN_HOST_IP
Environment=KVN_DIR=$KVN_DIR
ExecStart=/usr/bin/docker compose up dns
ExecStop=/usr/bin/docker compose stop dns
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable kvn-panel.service kvn-dns.service
    info "Systemd services installed and enabled."
else
    warn "Skipping systemd installation."
fi

# Start services
info "Starting services..."
cd "$SCRIPT_DIR"
docker compose up -d

info ""
info "Installation complete!"
info ""
info "Panel URL: http://$KVN_HOST_IP:$KVN_PORT/"
info ""
info "Next steps:"
info "  1. Open the panel URL in your browser"
info "  2. Add VPN clients using the web interface"
info "  3. Configure Windows clients with pc/kvn-setup.ps1"
info ""
info "Logs: docker compose logs -f"
