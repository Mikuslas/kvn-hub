# Kerio Control VPN client container
# Uses the official Kerio VPN client for Linux (kvpncsvc)
#
# IMPORTANT: The Kerio installer package (.deb) is NOT included.
# Download it from https://www.kerio.com/support/kerio-control/vpn-client
# and place it in this directory before building:
#   kerio-control-vpnclient-*-linux-amd64.deb
#
# Example:
#   curl -fsSL -o kerio-control-vpnclient.deb \
#     https://cdn.kerio.com/dwn/control/control-10.0.1-9549/kerio-control-vpnclient-10.0.1-9549-p1-linux-amd64.deb
#   docker build -t kvn-kerio:local .
#
FROM debian:12-slim

# Version can be overridden at build time
ARG KERIO_DEB=kerio-control-vpnclient-10.0.1-9549-p1-linux-amd64.deb
# SHA-256 checksum for integrity verification (update when upgrading)
ARG KERIO_SHA256=b7b00f4884715ea8731cc9ec980bf6a630e8ae847ee3ce2243aef7414b9615de

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      libcurl4 libuuid1 libstdc++6 procps iproute2 python3 ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Copy the Kerio package (must be downloaded separately)
COPY ${KERIO_DEB} /tmp/kerio.deb

# Extract the package without running install scripts
# (we don't need the setup wizard or systemd service)
# Extract only usr/ to avoid breaking Debian's lib/ symlink structure
RUN echo "${KERIO_SHA256}  /tmp/kerio.deb" | sha256sum -c - \
 && mkdir /tmp/kx && dpkg-deb -x /tmp/kerio.deb /tmp/kx \
 && cp -a /tmp/kx/usr/sbin/kvpncsvc /usr/sbin/ \
 && cp -a /tmp/kx/usr/lib/. /usr/lib/ \
 && rm -rf /tmp/kx /tmp/kerio.deb && ldconfig \
 && rm -f /etc/kerio-kvc.conf && ln -s /run/kvn/kerio-kvc.conf /etc/kerio-kvc.conf \
 && rm -rf /var/log/kerio-kvc && ln -s /run/kvn/logs /var/log/kerio-kvc \
 && rm -rf /var/lib/kerio-control-vpn /var/lib/kerio-kvc \
 && ln -s /run/kvn/lib /var/lib/kerio-control-vpn && ln -s /run/kvn/lib /var/lib/kerio-kvc

# Configuration and logs only in memory (tmpfs /run/kvn)
COPY kvn-ctl /usr/local/bin/kvn-ctl
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 755 /usr/local/bin/kvn-ctl /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
