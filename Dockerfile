# SAGE Multi-stage Dockerfile
# Optimized for production with minimal image size

# Stage 1: Builder
# Base images are pinned by digest (multi-arch index); Dependabot keeps the tag and digest in step.
FROM golang:1.26.12-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS builder

# Install build dependencies
RUN apk add --no-cache \
    git \
    gcc \
    musl-dev \
    make

# Set working directory
WORKDIR /app

# Copy go mod files, also those of the modules that go.mod replaces with a folder
COPY go.mod go.sum ./
COPY core/go.mod core/go.sum ./core/
COPY adapters/keystore/file/go.mod adapters/keystore/file/go.sum ./adapters/keystore/file/
COPY adapters/registry/ethereum/go.mod adapters/registry/ethereum/go.sum ./adapters/registry/ethereum/
COPY adapters/websocket/go.mod adapters/websocket/go.sum ./adapters/websocket/

# Download and verify dependencies against go.sum; never modify go.mod during the build
ENV GOFLAGS=-mod=readonly
RUN go mod download && go mod verify

# Copy source code
COPY . .

# Build all binaries. Without VERSION they have the version in the file VERSION.
ARG VERSION
ARG BUILD_DATE
RUN make build third-party-licenses

# Stage 2: Runtime
FROM alpine:3.24.2@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6

# Upgrade the base packages first so the image does not ship OS-level CVEs
# already fixed in the Alpine repositories (e.g. OpenSSL), then install
# runtime dependencies.
RUN apk upgrade --no-cache && \
    apk add --no-cache \
    ca-certificates \
    tzdata

# Create non-root user
RUN addgroup -g 1000 sage && \
    adduser -D -u 1000 -G sage sage

# Set working directory
WORKDIR /home/sage

# Copy binaries from builder
COPY --from=builder /app/build/bin/* /usr/local/bin/
COPY LICENSE LICENSES/GPL-3.0.txt NOTICE /usr/share/licenses/sage/
COPY --from=builder /app/build/THIRD_PARTY_LICENSES.txt /usr/share/licenses/sage/

# Copy configuration templates if they exist
RUN --mount=type=bind,from=builder,source=/app,target=/tmp/app \
    if [ -f /tmp/app/config.yaml.example ]; then \
        cp /tmp/app/config.yaml.example /home/sage/config.yaml.example; \
    fi

# Set ownership
RUN chown -R sage:sage /home/sage

# Switch to non-root user
USER sage

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD sage-crypto help >/dev/null 2>&1 || exit 1

# Expose ports (adjust as needed)
EXPOSE 8080

# Default command
CMD ["sage-crypto", "help"]
