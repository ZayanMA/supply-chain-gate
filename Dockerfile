FROM golang:1.22-alpine AS builder
WORKDIR /build
# Cache dependencies
COPY go.mod go.sum ./
RUN go mod download
# Build
COPY . .
RUN CGO_ENABLED=1 GOOS=linux go build -ldflags="-s -w" -o gate ./cmd/gate/
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o gatectl ./cmd/gatectl/

FROM alpine:3.19
RUN apk --no-cache add ca-certificates sqlite-libs
RUN adduser -D -u 1000 gate
WORKDIR /app
COPY --from=builder /build/gate .
COPY --from=builder /build/gatectl .
COPY policies/ ./policies/
RUN mkdir -p /data && chown gate:gate /data
USER gate
ENV GATE_LISTEN_ADDR=:8080
ENV GATE_POLICY_DIR=/app/policies
ENV GATE_DATABASE_PATH=/data/gate.db
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD wget -qO- http://localhost:8080/healthz || exit 1
ENTRYPOINT ["./gate"]
