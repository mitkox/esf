# ESF v1.0.0 Cube template recipe. Qualification is recorded separately.
#
# The pinned vendor base (cubesandbox-base 2026.16) ships `envd` built with Go
# 1.25.4. It carries Go Standard Library advisories with fixes only in newer
# toolchains. This recipe rebuilds `envd` from its pinned upstream source with
# the pinned Go 1.27.5 toolchain and copies the rebuilt static binary over the
# vendor payload. The vendor base layer is otherwise unchanged.
#
# The main template ships `envd` and the pinned OpenCode 2.5.1 package only.
# Prime is operator-provisioned through an overlay or dedicated template, not
# this recipe.
#
# Provenance (bound by release/inventory.json and verify-release-inventory.py):
#   envd:   https://github.com/e2b-dev/runtime tag 2026.30
#           commit f32ee8a2a50052f32e3632ceb451111a98dd5104
#           source archive sha256 2a99173a6a633c51ecd73f7c23b2cc1c5d30f6e5b20bd57094a121d9c7ba4698
#           rebuilt binary sha256 f71ecdd34a08f7093b67cdb573188899bd6887bfdad4b7a56512048db0fdc327
ARG GO_BUILDER=docker.io/library/golang@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb
ARG NODE_BASE=docker.io/library/node@sha256:dbb2466ce9312874d6fb2e7424c0b85a11ba3da17d1c322d0760c78c47d031ff
ARG CUBE_BASE=ghcr.io/tencentcloud/cubesandbox-base@sha256:a1dd972a4eef85448f967daed3bda42c6be2b7f42bf64c1f4d38e63b3e935472
# Rebuild provenance (also recorded as labels on the cube-template stage).
ARG ENVD_TAG=2026.30
ARG ENVD_COMMIT=f32ee8a2a50052f32e3632ceb451111a98dd5104
ARG ENVD_ARCHIVE_SHA256=2a99173a6a633c51ecd73f7c23b2cc1c5d30f6e5b20bd57094a121d9c7ba4698
ARG ENVD_BINARY_SHA256=f71ecdd34a08f7093b67cdb573188899bd6887bfdad4b7a56512048db0fdc327

FROM ${GO_BUILDER} AS envd
ARG TARGETARCH
ADD --checksum=sha256:2a99173a6a633c51ecd73f7c23b2cc1c5d30f6e5b20bd57094a121d9c7ba4698 \
    https://github.com/e2b-dev/runtime/archive/f32ee8a2a50052f32e3632ceb451111a98dd5104.tar.gz /tmp/runtime.tar.gz
# Build the envd module alone. authn 0.2 takes *http.Request directly.
# The pinned archive's handler uses only BasicAuth, which has the same signature.
RUN test "$TARGETARCH" = amd64 && \
    tar -xzf /tmp/runtime.tar.gz -C /tmp && \
    cd /tmp/runtime-f32ee8a2a50052f32e3632ceb451111a98dd5104/packages/envd && \
    sed -i -e '/"os\/user"/a\    "net/http"' -e 's/req authn.Request/req *http.Request/' internal/permissions/authenticate.go && \
    GOWORK=off go get connectrpc.com/authn@v0.2.0 connectrpc.com/connect@v1.21.1 github.com/e2b-dev/fsnotify@v0.0.2 \
           github.com/getkin/kin-openapi@v0.154.0 github.com/go-chi/chi/v5@v5.5.0 \
           github.com/oapi-codegen/runtime@v1.10.0 github.com/prometheus/procfs@v0.23.0 \
           github.com/rs/zerolog@v1.35.1 github.com/shirou/gopsutil/v4@v4.26.11 \
           github.com/stretchr/testify@v1.12.1 github.com/txn2/txeh@v1.8.1 google.golang.org/protobuf@v1.36.12 \
           golang.org/x/crypto@v0.61.0 golang.org/x/mod@v0.44.0 golang.org/x/net@v0.65.0 \
           golang.org/x/sync@v0.25.0 golang.org/x/sys@v0.51.0 golang.org/x/text@v0.45.0 golang.org/x/tools@v0.54.0 && \
    GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -a -trimpath -buildvcs=false \
      -ldflags "-X=main.commitSHA=f32ee8a2 -s -w" -o /out/envd . && \
    echo 'f71ecdd34a08f7093b67cdb573188899bd6887bfdad4b7a56512048db0fdc327  /out/envd' | sha256sum -c - && \
    /out/envd -version && /out/envd -commit

FROM ${NODE_BASE} AS opencode
ARG TARGETARCH
WORKDIR /src/agents/opencode
COPY agents/opencode/package.json agents/opencode/package-lock.json ./
RUN test "$TARGETARCH" = amd64 && npm ci --ignore-scripts && \
    echo '68a16c6e3c1ee6d1872bfdc8d5f42aeedfed863cfff3fc4a69e895678d9e025b  node_modules/@opencode/cli-linux-x64-baseline/bin/opencode' | sha256sum -c -

FROM ${CUBE_BASE} AS cube-template
ARG TARGETARCH
# Rebuilt vendor payloads (see provenance above).
ARG CUBE_BASE \
    ENVD_TAG \
    ENVD_COMMIT \
    ENVD_ARCHIVE_SHA256 \
    ENVD_BINARY_SHA256
# The openssl/libssl3/libbrotli1/apt/libapt-pkg6.0 versions are the pinned
# Ubuntu security updates for the base image's advisories; refresh them with a
# new recipe when Ubuntu supersedes these versions.
#
# Replace the embedded chi and Go networking dependencies during the rebuild.
# The two checksum tests bind these overrides and the authn adaptation.
RUN test "$TARGETARCH" = amd64 && apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates git python3 libatomic1 \
    openssl=3.0.2-0ubuntu1.31 libssl3=3.0.2-0ubuntu1.31 libbrotli1=1.0.9-2ubuntu0.1 \
    apt=2.4.15ubuntu0.1 libapt-pkg6.0=2.4.15ubuntu0.1 && \
    rm -rf /var/lib/apt/lists/* && \
    mkdir -p /opt/esf/agents && \
    dpkg-query -W -f='${binary:Package}=${Version}\n' ca-certificates git python3 libatomic1 \
      openssl libssl3 libbrotli1 apt libapt-pkg6.0 > /opt/esf/apt-package-versions.txt
COPY --from=envd /out/envd /usr/bin/envd
COPY --from=opencode /src/agents/opencode/node_modules/@opencode/cli-linux-x64-baseline/bin/opencode /opt/esf/agents/opencode2
RUN chmod 0755 /usr/bin/envd /opt/esf/agents/opencode2 && \
    echo 'f71ecdd34a08f7093b67cdb573188899bd6887bfdad4b7a56512048db0fdc327  /usr/bin/envd' | sha256sum -c - && \
    echo '68a16c6e3c1ee6d1872bfdc8d5f42aeedfed863cfff3fc4a69e895678d9e025b  /opt/esf/agents/opencode2' | sha256sum -c - && \
    /usr/bin/envd -version && /usr/bin/envd -commit
LABEL org.opencontainers.image.title="ESF Cube template" \
      io.esf.cube.base="${CUBE_BASE}" \
      io.esf.envd.tag="${ENVD_TAG}" \
      io.esf.envd.commit="${ENVD_COMMIT}" \
      io.esf.envd.source_archive_sha256="${ENVD_ARCHIVE_SHA256}" \
      io.esf.envd.binary_sha256="${ENVD_BINARY_SHA256}"
ENV PATH=/opt/esf/agents:${PATH}
WORKDIR /workspace
EXPOSE 49983 49999
