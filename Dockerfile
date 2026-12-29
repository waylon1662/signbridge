# syntax=docker/dockerfile:1

FROM rust:1.100.1-bookworm AS build
RUN rustup target add wasm32-unknown-unknown \
    && cargo install --locked --version 0.3.14 cargo-leptos
WORKDIR /src
COPY . .
ENV SQLX_OFFLINE=true
ENV CARGO_BUILD_JOBS=8
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo leptos build --release \
    && mkdir /out \
    && cp target/release/jas /out/ \
    && cp -r target/site /out/

FROM debian:bookworm-slim
ARG GIT_SHA=unknown
ENV SIGNBRIDGE_GIT_SHA=$GIT_SHA
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 jas \
    && install -d -o jas -g jas /var/lib/jas
COPY --from=build /out/jas /usr/local/bin/jas
COPY --from=build /out/site /usr/local/share/jas/site
ENV LEPTOS_OUTPUT_NAME=jas \
    LEPTOS_SITE_ROOT=/usr/local/share/jas/site \
    LEPTOS_SITE_PKG_DIR=pkg \
    LEPTOS_ENV=PROD
USER jas
# Relative defaults (jas.toml, jas.db, ipas/) resolve here.
WORKDIR /var/lib/jas
VOLUME /var/lib/jas
EXPOSE 3000
# slim has no curl/wget; bash /dev/tcp against the public
# /version endpoint. Bind port is config-dependent (default
# 3000, deployed jas.toml uses 18786): try both, or set
# JAS_HEALTH_PORT to pin one.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD bash -c 'for p in ${JAS_HEALTH_PORT:-18786} 3000; do exec 3<>/dev/tcp/127.0.0.1/$p 2>/dev/null && printf "GET /version HTTP/1.0\r\n\r\n" >&3 && head -1 <&3 | grep -q " 200 " && exit 0; done; exit 1'
CMD ["jas"]
