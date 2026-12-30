# syntax=docker/dockerfile:1
# Hai ảnh từ một tệp:
#   docker build --target api -t hitechcloud-waf-api .
#   docker build --target gateway -t hitechcloud-waf-gateway .

FROM node:22-slim AS web
WORKDIR /src
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM rust:1-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang libssl-dev pkg-config && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/usr/local/cargo/git --mount=type=cache,target=/src/target \
    cargo build --release --locked -p waf-api -p waf-gateway && cp target/release/waf-api target/release/waf-gateway /

FROM debian:bookworm-slim AS base
COPY LICENSE /usr/share/doc/hitechcloud-waf/LICENSE
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl libssl3 && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /var/lib/hitechcloud-waf --create-home waf

FROM base AS api
COPY --from=build /waf-api /usr/local/bin/
COPY --from=web /src/dist /usr/share/hitechcloud-waf/web
ENV WAF_WEB_DIR=/usr/share/hitechcloud-waf/web
USER waf
EXPOSE 8080
HEALTHCHECK --interval=15s --start-period=20s CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1
CMD ["waf-api"]

FROM base AS gateway
COPY --from=build /waf-gateway /usr/local/bin/
USER waf
VOLUME /var/lib/hitechcloud-waf
EXPOSE 80 443
HEALTHCHECK --interval=15s --start-period=20s CMD curl -fsS http://127.0.0.1/.hwaf/health || exit 1
CMD ["waf-gateway"]
