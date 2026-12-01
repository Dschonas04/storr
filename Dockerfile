FROM rust:1.100-alpine AS bau
RUN apk add --no-cache musl-dev
WORKDIR /quelle
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo test --release --locked --quiet && cargo build --release --locked \
 && mkdir /daten

FROM scratch
COPY --from=bau /quelle/target/release/storr /storr
COPY --from=bau --chown=10001:10001 /daten /daten
USER 10001:10001
ENV STORR_DATEN=/daten STORR_ADRESSE=:9000
VOLUME /daten
EXPOSE 9000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["/storr", "--gesund"]
ENTRYPOINT ["/storr"]
