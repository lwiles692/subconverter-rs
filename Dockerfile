FROM rust:1-slim-bookworm AS builder
ARG SUBCONVERTER_VERSION=""

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY base ./base

RUN if [ -n "${SUBCONVERTER_VERSION}" ]; then \
      SUBCONVERTER_VERSION="${SUBCONVERTER_VERSION}" cargo build --release --locked; \
    else \
      cargo build --release --locked; \
    fi

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tzdata \
    && rm -rf /var/lib/apt/lists/*

ENV TZ=UTC
COPY --from=builder /app/target/release/subconverter /usr/local/bin/subconverter
COPY --from=builder /app/base /base

WORKDIR /base
EXPOSE 25500/tcp
ENTRYPOINT ["subconverter"]
