# Stage 1: Build massdns from source
FROM debian:bookworm-slim AS massdns-builder

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      git \
      make \
      gcc \
      libc-dev \
    && update-ca-certificates \
    && git clone --depth 1 https://github.com/blechschmidt/massdns.git /massdns \
    && cd /massdns && make

# Stage 2: Build puredns binary
FROM golang:1.22-alpine AS puredns-builder

RUN apk add --no-cache git ca-certificates \
    && go install github.com/d3mondev/puredns/v2@latest

# Stage 3: Final runtime image
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=massdns-builder /massdns/bin/massdns /usr/local/bin/massdns
COPY --from=puredns-builder /go/bin/puredns      /usr/local/bin/puredns
RUN chmod +x /usr/local/bin/massdns /usr/local/bin/puredns

WORKDIR /workspace
ENTRYPOINT ["puredns"]
