#!/bin/bash
# Kerio container entrypoint - wait indefinitely
# kvn-ctl starts kvpncsvc when connecting
set -e

mkdir -p /run/kvn/logs /run/kvn/lib
chmod 700 /run/kvn

# Wait for signals
exec sleep infinity
