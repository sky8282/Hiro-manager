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

COPY Hiro.py ./Hiro.py
COPY hiro/ ./hiro/
COPY --from=builder /out/Hiro-manager /app/Hiro-manager
RUN chmod +x /app/Hiro-manager

ENTRYPOINT ["/app/Hiro-manager"]