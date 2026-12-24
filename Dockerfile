# CCOS Enterprise: the operator command and the governed MCP server.
# Build:  docker build -t ccos-enterprise .
# Use:    see docs/DEPLOYMENT.md, "Container"
FROM rust:1.89.0-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p ccos-enterprise-mcp \
      --bin ccos-enterprise --bin ccos-enterprise-mcp-server \
 && python3 scripts/third-party-notices.py ccos-enterprise-mcp > /THIRD-PARTY-NOTICES.txt

FROM debian:bookworm-slim
# Fixed numeric identity, so that a mounted volume can be prepared for it.
RUN groupadd --gid 10001 ccos \
 && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin ccos \
 && install -d -o 10001 -g 10001 -m 0700 /data /keys
COPY --from=build /src/target/release/ccos-enterprise /src/target/release/ccos-enterprise-mcp-server /usr/local/bin/
COPY --from=build /THIRD-PARTY-NOTICES.txt /src/LICENSE.md /src/LICENSING.md /usr/share/doc/ccos-enterprise/
USER 10001:10001
WORKDIR /data
# Two volumes: a copy of the data must not carry its key.
VOLUME ["/data", "/keys"]
ENV CCOS_ENTERPRISE_HOME=/data/home CCOS_ENTERPRISE_KEY_FILE=/keys/ccos.key.json
ENTRYPOINT ["ccos-enterprise"]
CMD ["help"]
