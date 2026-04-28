FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      git \
      dnsutils \
      libssl-dev \
    && pip install --no-cache-dir dnsrecon \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
ENTRYPOINT ["dnsrecon"]
