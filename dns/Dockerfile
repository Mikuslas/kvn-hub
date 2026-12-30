FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    iptables \
    iproute2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY kvn-dns.py .

CMD ["python3", "kvn-dns.py"]
