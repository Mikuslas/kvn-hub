# OpenConnect VPN client container (Cisco AnyConnect-compatible)
# Uses the open-source OpenConnect client
FROM debian:12-slim

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openconnect vpnc-scripts iproute2 iptables python3 procps ca-certificates \
 && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /run/kvn && chmod 700 /run/kvn

COPY kvn-ctl /usr/local/bin/kvn-ctl
COPY kvn-oc-script /usr/local/bin/kvn-oc-script
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 755 /usr/local/bin/kvn-ctl /usr/local/bin/kvn-oc-script /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
