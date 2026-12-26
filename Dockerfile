FROM rust:1-alpine AS build
WORKDIR /src
COPY Cargo.toml ./
COPY src ./src
RUN cargo build --release

FROM alpine:3.21
COPY --from=build /src/target/release/unclause /usr/local/bin/unclause
ENTRYPOINT ["unclause"]
