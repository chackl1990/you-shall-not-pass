# syntax=docker/dockerfile:1
# Build with sh dockerbuild/rust/build.sh to enforce the shared CPU quota.
FROM rust:1.101.0-alpine3.24@sha256:35e1d77c3d3b5ba76e45a220f399bb331f6fdec5542b902bbbf76f4cd5c925ac AS build
RUN nice -n 19 apk add --no-cache build-base util-linux-misc
WORKDIR /src/rust
COPY rust/Cargo.toml rust/Cargo.lock rust/build.rs ./
COPY rust/src/ src/
COPY app/catalog/feeds.json /src/app/catalog/
COPY app/public/access.js app/public/locations.js app/public/locations.css app/public/auth.js app/public/certificates.js app/public/form.css app/public/form.js app/public/stream.js /src/app/public/
COPY app/public/mark.svg app/public/icon.svg app/public/tabler.min.css app/public/tabler.min.js app/public/gate.css app/public/monitoring.css app/public/monitoring.js /src/app/public/
COPY dockerbuild/update-signing.pub /src/dockerbuild/update-signing.pub
# Initial build only. No compiler, source or scripts go into the runtime.
ARG CARGO_BUILD_JOBS
# Cache downloaded crates across builds. Intermediate objects and compiler
# temporary files live on tmpfs with a shared size limit.
RUN --mount=type=cache,id=ysnp-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=tmpfs,target=/src/rust/target,size=1073741824 \
    set -eu; test -n "$CARGO_BUILD_JOBS"; target=$(rustc -vV | sed -n 's/^host: //p'); test -n "$target"; \
    mkdir target/tmp; export TMPDIR=/src/rust/target/tmp; \
    export RUSTFLAGS="-C target-feature=+crt-static"; \
    nice -n 19 ionice -c 3 chrt --idle 0 cargo build --locked --release --bins --target "$target"; \
    mkdir /out; \
    for task in supervisor management certificates public relay; do \
      if readelf -l "target/$target/release/ysnp-$task" | grep -q INTERP; then exit 1; fi; \
      install -m 0555 "target/$target/release/ysnp-$task" /out/; \
    done
# Updating only the revision or deployment scripts can reuse the binaries.
ARG GATE_REVISION=unknown
RUN printf '%s\n' "$GATE_REVISION" > /revision

# The minimal image strips the debug executable. Restore only the matching
# executable and module from verified APKs, without running package scripts.
FROM docker.angie.software/angie:1.12.8-minimal@sha256:747f02e8ff4193f028db65a5309a14904d407fff1aebdb77c250a7fad16ef905 AS engine
ARG ANGIE_MIN_VERSION=1.12.8-r0
RUN set -eu; \
    mkdir /vendor-keys /apks /package; \
    cp /etc/apk/keys/angie-signing.rsa /vendor-keys/; \
    echo '180802f4ce816e61d9f9e325566b10f4e6c175215dddcb1aaf2185c4ab01e376  /vendor-keys/angie-signing.rsa' | sha256sum -c -; \
    apk --no-cache --keys-dir /vendor-keys --repositories-file /dev/null \
      --repository https://download.angie.software/angie/alpine/v3.24/main \
      fetch --from none --output /apks angie angie-module-headers-more; \
    arch=$(apk --print-arch); \
    for name in angie angie-module-headers-more; do \
      set -- /apks/"$name"-[0-9]*.apk; test "$#" -eq 1; \
      apk --keys-dir /vendor-keys verify "$1"; \
      tar -xzOf "$1" .PKGINFO > /tmp/metadata; \
      grep -Fx "pkgname = $name" /tmp/metadata; \
      grep -Fx "arch = $arch" /tmp/metadata; \
      version=$(awk '$1 == "pkgver" {print $3}' /tmp/metadata); \
      test -n "$version"; \
      if [ "$name" = angie ]; then \
        for floor in 1.12.8-r0 "$ANGIE_MIN_VERSION"; do \
          apk version -c "$floor"; \
          case "$(apk version -t "$version" "$floor")" in '='|'>') ;; *) exit 1 ;; esac; \
        done; \
        core="$version"; \
      else test "$version" = "$core"; fi; \
      apk --keys-dir /vendor-keys extract --no-chown --destination /package "$1"; \
    done; \
    mkdir -p /jail/run/engine /jail/run/console /jail/run/ysnp /jail/run/config /jail/run/gateway /jail/run/certificates /jail/etc/angie /jail/etc/ssl/certs /jail/lib /jail/usr/lib/angie/modules /jail/usr/sbin /jail/var/cache/angie /jail/var/log/angie; \
    cp -L /lib/ld-musl-*.so.1 /jail/lib/; \
    cp -L /usr/lib/libz.so.1 /usr/lib/libpcre2-8.so.0 /usr/lib/libssl.so.3 /usr/lib/libcrypto.so.3 /jail/usr/lib/; \
    cp -L /etc/ssl/certs/ca-certificates.crt /jail/etc/ssl/certs/; \
    printf '# Loopback-only test configuration\n' > /jail/etc/resolv.conf; \
    cp /package/usr/sbin/angie-debug /jail/usr/sbin/; \
    cp /package/usr/lib/angie/modules/ngx_http_headers_more_filter_module-debug.so /jail/usr/lib/angie/modules/; \
    mkdir -p /tools/etc/apk /tools/lib/apk/db /tools/var/lib/ysnp-updates /tools/usr/lib /tools/sbin /tools/lib /tools/etc/ssl/certs; \
    mkdir -p /tools/run/ysnp-members /tools/run/ysnp-sources /tools/run/ysnp-patch /tools/run/ysnp /tools/run/ysnp-jobs /tools/run/ysnp-management /tools/var/lib/ysnp-gateway /tools/var/lib/ysnp-console; \
    chown 111:111 /tools/var/lib/ysnp-gateway; \
    chmod 0700 /tools/var/lib/ysnp-gateway; \
    chown 110:110 /tools/var/lib/ysnp-console; \
    chmod 0700 /tools/var/lib/ysnp-console /tools/var/lib/ysnp-updates; \
    touch /tools/etc/apk/world /tools/lib/apk/db/installed; \
    cp /sbin/apk /tools/sbin/; \
    cp -a /lib/ld-musl-*.so.1 /lib/libc.musl-*.so.1 /tools/lib/; \
    cp -L /usr/lib/libapk.so.* /usr/lib/libcrypto.so.3 /usr/lib/libssl.so.3 /usr/lib/libz.so.1 /tools/usr/lib/; \
    cp -a /etc/ssl/cert.pem /tools/etc/ssl/; \
    cp -L /etc/ssl/certs/ca-certificates.crt /tools/etc/ssl/certs/; \
    cp -r /vendor-keys /tools/; \
    echo "$core" > /angie.version; \
    cd /jail; \
    sha256sum /jail/usr/sbin/angie-debug /jail/usr/lib/angie/modules/ngx_http_headers_more_filter_module-debug.so > /tmp/digests; \
    sed 's|  /jail/|  /|' /tmp/digests > /angie.sha256; \
    chmod -R a-w /jail
COPY --chmod=0444 dockerbuild/rust/ysnp.conf /jail/etc/angie/ysnp.conf
RUN set -eu; for slot in a b; do \
    sed "1c load_module /run/engine/$slot/headers.so;" /jail/etc/angie/ysnp.conf >"/jail/etc/angie/ysnp-$slot.conf"; \
    chmod 0444 "/jail/etc/angie/ysnp-$slot.conf"; done

FROM scratch AS runtime
COPY --from=engine /tools/ /
COPY --from=engine --chmod=0444 /angie.version /etc/ysnp/angie.version
COPY --from=engine --chmod=0444 /angie.sha256 /etc/ysnp/angie.sha256
COPY --from=engine /jail/ /opt/angie/
COPY --from=build /out/ /usr/local/bin/
COPY --from=build --chmod=0444 /revision /etc/ysnp/revision
COPY LICENSE /LICENSE
COPY app/Tabler-LICENSE /usr/share/doc/ysnp/Tabler-LICENSE
ENTRYPOINT ["/usr/local/bin/ysnp-supervisor", "launch"]
CMD ["run"]
