# built on the build machine, not in emulation: Go cross-compiles
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder

ARG TARGETARCH

WORKDIR /build/vault_dump
COPY . .

RUN apk add --no-cache git just \
    && go mod download \
    && just linux-$TARGETARCH \
    && adduser -D -g '' vault_dump

FROM alpine:3.25

ARG TARGETARCH

COPY --from=builder /build/vault_dump/build/vault_dump-linux-$TARGETARCH /usr/bin/vault_dump
COPY --from=builder /etc/passwd /etc/passwd

USER vault_dump
ENTRYPOINT [ "/usr/bin/vault_dump" ]
