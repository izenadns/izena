# syntax=docker/dockerfile:1@sha256:4edf897a3ffa55b89f906fc8cc78afdb3f1834cc9c7083565e611a8a7d5fe99e

# Keep the build toolchains on exact patch releases. The final runtime uses a
# digest-pinned image and contains no compiler, package manager, or source tree.
FROM --platform=$BUILDPLATFORM node:26.13.1-bookworm-slim@sha256:5df79989ed685e09f0a98019db4cebfb22fb9df1a53c0161664a011f7ff6b0f1 AS web-builder
WORKDIR /src
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml web/
RUN npm install --global pnpm@12.18.0 && pnpm --dir web install --frozen-lockfile
COPY web web
RUN pnpm --dir web build

FROM --platform=$BUILDPLATFORM golang:1.27.4-bookworm@sha256:4fa7c968ba93f1635670522dbb01a2c78150443e1385746924566079f36570ea AS app-builder
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
WORKDIR /src
COPY . .
COPY --from=web-builder /src/internal/webassets/assets/build internal/webassets/assets/build
RUN make prepare-connectors
ARG TARGETOS
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go build \
    -mod=readonly \
    -trimpath \
    -ldflags "-X github.com/izenadns/izena/internal/buildinfo.version=${VERSION} -X github.com/izenadns/izena/internal/buildinfo.commit=${COMMIT} -X github.com/izenadns/izena/internal/buildinfo.buildDate=${BUILD_DATE}" \
    -o /out/izena ./cmd/izena

FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS certificates

FROM scratch AS runtime

ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
LABEL org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.created="${BUILD_DATE}"
COPY --from=certificates /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/izena"]

FROM runtime AS release
ARG VERSION
ARG TARGETARCH
COPY --from=binaries /izena_${VERSION}_linux_${TARGETARCH} /izena

FROM runtime AS source
COPY --from=app-builder /out/izena /izena
