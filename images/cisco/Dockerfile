# Cisco AnyConnect VPN client container (official Linux client)
# Multi-stage build: compiles the rename shim, then sets up the AnyConnect client
#
# IMPORTANT: The Cisco AnyConnect installer is NOT included.
# Download it from your organization's Cisco portal or Cisco.com
# and place it in this directory before building:
#   anyconnect-linux64-*.sh
#
# Example:
#   cp ~/Downloads/anyconnect-linux64-4.10.07061-core-vpn-webdeploy-k9.sh images/cisco/
#   docker build -t kvn-cisco:local images/cisco/

# Stage 1: Compile the LD_PRELOAD shim for rename/remove workarounds
FROM gcc:12 AS builder

WORKDIR /build
COPY kvn_rename_shim.c .

RUN gcc -shared -fPIC -o libkvn_rename.so kvn_rename_shim.c -ldl \
 && strip libkvn_rename.so

# Stage 2: Build the AnyConnect container
FROM ubuntu:24.04

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      iproute2 iptables python3 ca-certificates procps openssl kmod bind9-dnsutils net-tools \
      libxml2 libcurl4t64 libnss3 libnspr4 libnss3-tools libdbus-1-3 libglib2.0-0t64 zlib1g libstdc++6 \
 && rm -rf /var/lib/apt/lists/*

# Copy the compiled shim from builder stage
COPY --from=builder /build/libkvn_rename.so /usr/local/lib/libkvn_rename.so

# Copy the AnyConnect installer (must be downloaded separately)
COPY anyconnect-linux64-*.sh /tmp/anyconnect.sh

# Silent installation of official client without systemd
RUN mkdir -p /etc/init.d /usr/local/bin \
 && printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/systemctl \
 && chmod 755 /usr/local/bin/systemctl \
 && chmod 755 /tmp/anyconnect.sh \
 && (echo y | bash /tmp/anyconnect.sh || true) \
 && pkill -9 vpnagentd >/dev/null 2>&1 || true \
 && rm -f /usr/local/bin/systemctl /tmp/anyconnect.sh \
 && rm -rf /tmp/anyconnect* \
 && test -x /opt/cisco/anyconnect/bin/vpnagentd \
 && test -x /opt/cisco/anyconnect/bin/vpn \
 && echo "=== Verifying vpnagentd dependencies ===" \
 && ldd /opt/cisco/anyconnect/bin/vpnagentd \
 && echo "=== Verifying vpn CLI dependencies ===" \
 && ldd /opt/cisco/anyconnect/bin/vpn \
 && ! (ldd /opt/cisco/anyconnect/bin/vpnagentd /opt/cisco/anyconnect/bin/vpn | grep -i "not found")

# Profiles, client certificates and user state only in tmpfs /run/kvn
RUN mkdir -p /opt/.cisco/certificates /opt/cisco/anyconnect \
 && rm -rf /opt/cisco/anyconnect/profile \
 && ln -s /run/kvn/profile /opt/cisco/anyconnect/profile \
 && rm -rf /opt/.cisco/certificates/client \
 && ln -s /run/kvn/certs/client /opt/.cisco/certificates/client \
 && rm -rf /root/.cisco \
 && ln -s /run/kvn/root-cisco /root/.cisco

# Keep source for reference
COPY kvn_rename_shim.c /usr/local/src/kvn_rename_shim.c

COPY kvn-ctl /usr/local/bin/kvn-ctl
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 755 /usr/local/lib/libkvn_rename.so /usr/local/bin/kvn-ctl /usr/local/bin/entrypoint.sh

# Disable AnyConnect Downloader: IKEv2-only gateways have port 443 (client services) closed
RUN sed -i 's|<BypassDownloader>false</BypassDownloader>|<BypassDownloader>true</BypassDownloader>|' \
    /opt/cisco/anyconnect/AnyConnectLocalPolicy.xml 2>/dev/null || true

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
