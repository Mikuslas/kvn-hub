# IPsec VPN client container (strongSwan for FortiGate-style VPN)
# Supports IKEv1 (PSK + XAuth) and IKEv2 (PSK + EAP)
FROM debian:12-slim

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      strongswan strongswan-swanctl charon-systemd \
      iproute2 iptables python3 procps dnsutils ca-certificates nginx-light \
 && rm -rf /var/lib/apt/lists/*

# Configuration directories
RUN mkdir -p /etc/swanctl/conf.d /etc/nginx/kvn \
 && ln -sf /dev/stdout /var/log/nginx/access.log \
 && ln -sf /dev/stderr /var/log/nginx/error.log

# strongSwan configuration for kvn-ctl generated configs
COPY strongswan-kvn.conf /etc/strongswan.d/kvn.conf
COPY empty.conf /etc/swanctl/empty.conf
COPY nginx.conf /etc/nginx/nginx.conf

COPY kvn-ctl /usr/local/bin/kvn-ctl
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 755 /usr/local/bin/kvn-ctl /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
