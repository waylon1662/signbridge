# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# Base images pinned by digest (tag kept for readability);
# update tag and digest together.
FROM rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS build
RUN rustup target add wasm32-unknown-unknown \
    && cargo install --locked --version 0.3.14 cargo-leptos
WORKDIR /src
COPY . .
ENV SQLX_OFFLINE=true
ENV CARGO_BUILD_JOBS=8
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo leptos build --release --cargo-locked \
    && mkdir /out \
    && cp target/release/jas /out/ \
    && cp -r target/site /out/

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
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
