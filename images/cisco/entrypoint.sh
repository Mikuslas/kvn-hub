#!/bin/bash
# Cisco AnyConnect container entrypoint
set -e

mkdir -p /run/kvn/profile /run/kvn/certs/client/private /run/kvn/root-cisco /run/kvn/logs
chmod 700 /run/kvn /run/kvn/certs/client/private
mkdir -p /opt/.cisco/certificates/ca

# Wait for signals
exec sleep infinity
