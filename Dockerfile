FROM --platform=$BUILDPLATFORM golang:bookworm AS builder

ENV GOTOOLCHAIN=auto
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/Hiro-manager .

FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1
WORKDIR /app

RUN apt-get update && \
    apt-get install -y --no-install-recommends git ca-certificates tzdata && \
    rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY Hiro.py /opt/hiro-src/Hiro.py
COPY hiro/ /opt/hiro-src/hiro/
COPY --from=builder /out/Hiro-manager /opt/hiro-src/Hiro-manager
RUN chmod +x /opt/hiro-src/Hiro-manager && cp -a /opt/hiro-src/. /app/

ENTRYPOINT ["/bin/sh", "-c", "rm -f /app/Hiro-manager /app/Hiro.py && rm -rf /app/hiro && cp -a /opt/hiro-src/. /app/ && exec /app/Hiro-manager \"$@\"", "--"]