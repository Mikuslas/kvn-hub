#!/bin/bash
# Start strongSwan daemon and nginx, then wait
set -e

mkdir -p /run/kvn
chmod 700 /run/kvn

# Generate initial nginx config
/usr/local/bin/kvn-ctl render

# Start nginx for site proxying (optional, used if client has sites configured)
nginx -g 'daemon on;' 2>/dev/null || true

# Start strongSwan charon daemon
exec /usr/lib/ipsec/charon --use-syslog
