#!/bin/bash
# OpenConnect container entrypoint
set -e

mkdir -p /run/kvn
chmod 700 /run/kvn

# Wait for signals
exec sleep infinity
