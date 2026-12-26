# syntax=docker/dockerfile:1

FROM golang:1.23-alpine AS builder
WORKDIR /src

RUN apk add --no-cache ca-certificates

COPY go.mod go.sum* ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/cobrapreta ./cmd/cobrapreta && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/target-dummy ./arena/target-dummy

# Stage: Safe Arena Dummy Upstream
FROM alpine:3.20 AS runtime-dummy
RUN adduser -D -u 65532 -g "" nonroot
COPY --from=builder /out/target-dummy /usr/local/bin/target-dummy
USER 65532:65532
EXPOSE 3000
ENTRYPOINT ["/usr/local/bin/target-dummy"]

# Default Stage: Hardened CobraPreta Defense Engine
FROM alpine:3.20 AS runtime-cobrapreta
RUN apk add --no-cache ca-certificates && \
    adduser -D -u 65532 -g "" cobrapreta && \
    mkdir -p /var/lib/cobrapreta/canary && \
    chown -R 65532:65532 /var/lib/cobrapreta

WORKDIR /var/lib/cobrapreta
COPY --from=builder /out/cobrapreta /usr/local/bin/cobrapreta
COPY --from=builder /src/configs/cobrapreta.example.yaml /etc/cobrapreta/cobrapreta.yaml

USER 65532:65532
EXPOSE 8080 9090
ENTRYPOINT ["/usr/local/bin/cobrapreta"]
CMD ["-config", "/etc/cobrapreta/cobrapreta.yaml"]
