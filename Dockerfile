FROM rust:1.83-slim AS builder
WORKDIR /app
COPY Cargo.toml ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/kasakalkan-pdf-forensics /usr/local/bin/kasakalkan-pdf-forensics
ENTRYPOINT ["kasakalkan-pdf-forensics", "serve"]
