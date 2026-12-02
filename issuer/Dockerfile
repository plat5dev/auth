# syntax=docker/dockerfile:1.7

# ======================================================================
# Local Stage for development
FROM golang:1.25-bookworm AS local

WORKDIR /app

RUN GOTOOLCHAIN=auto go install github.com/air-verse/air@v1.62.0

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ENV PORT=5000
EXPOSE 5000 5001

CMD ["air", "-c", ".air.toml"]

# ======================================================================
# Builder Stage
FROM golang:1.25-bookworm AS builder

WORKDIR /app

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY . .

ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/auth ./

# ======================================================================
# Prod Stage
FROM debian:bookworm-slim AS prod

ARG VERSION=dev
ARG REVISION=
ARG SOURCE=https://github.com/plat5dev/auth

LABEL org.opencontainers.image.title="auth" \
      org.opencontainers.image.description="Plat5 Auth OIDC 1.0 + OAuth 2.0 issuer" \
      org.opencontainers.image.source="${SOURCE}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -r app && useradd -r -g app app

COPY --from=builder /out/auth ./auth

USER app

ENV PORT=5000
EXPOSE 5000 5001

ENTRYPOINT ["./auth"]
CMD ["serve"]
