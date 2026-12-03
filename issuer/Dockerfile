# syntax=docker/dockerfile:1.7

# ======================================================================
# Local Stage for development
FROM golang:1.26-bookworm AS local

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
FROM golang:1.26-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52 AS builder

WORKDIR /app

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

COPY . .

ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod \
    CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/auth ./

# ======================================================================
# Prod Stage (distroless static nonroot, UID 65532)
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS prod

ARG VERSION=dev
ARG REVISION=unknown
ARG SOURCE=https://github.com/plat5dev/auth

LABEL org.opencontainers.image.title="auth" \
      org.opencontainers.image.description="Plat5 Auth OIDC 1.0 + OAuth 2.0 issuer" \
      org.opencontainers.image.source="${SOURCE}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="MIT"

COPY --from=builder /out/auth /usr/local/bin/auth

USER 65532:65532

ENV PORT=5000
ENV INTERNAL_PORT=5001
EXPOSE 5000 5001

ENTRYPOINT ["/usr/local/bin/auth"]
CMD ["serve"]
