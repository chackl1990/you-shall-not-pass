# Built once per toolchain. Never give the compiler a Docker socket.
FROM rust:1.101.0-alpine3.24@sha256:35e1d77c3d3b5ba76e45a220f399bb331f6fdec5542b902bbbf76f4cd5c925ac
RUN nice -n 19 apk add --no-cache build-base util-linux-misc
WORKDIR /rust
ENTRYPOINT ["/bin/sh", "/compile.sh"]
