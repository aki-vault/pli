FROM rust:1-bookworm AS build
RUN rustup target add wasm32-unknown-unknown \
 && cargo install --locked wasm-pack@0.15.1
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    wasm-pack build crates/pli-crypto --profile wasm --target web --out-dir ../pli-server/static/pkg --no-pack \
 && cargo build --release --locked -p pli-server \
 && cp target/release/pli-server /pli-server \
 && mkdir /data

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /pli-server /usr/local/bin/pli-server
COPY --from=build /src/crates/pli-server/static /srv/pli/static
COPY --from=build --chown=nonroot:nonroot /data /data
ENV PLI_ADDRESS=0.0.0.0:3000 \
    PLI_ASSETS=/srv/pli/static \
    PLI_DATABASE=/data/pli.db
EXPOSE 3000
ENTRYPOINT ["/usr/local/bin/pli-server"]
