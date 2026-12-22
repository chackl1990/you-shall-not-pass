# syntax=docker/dockerfile:1
ARG BASE_IMAGE=base
ARG RUBY_IMAGE=ruby:trixie
FROM ${RUBY_IMAGE} AS ruby

FROM nginx:stable-trixie AS runtime
COPY --from=ruby /usr/local/ /usr/local/

# Build only the missing filter against the exact Nginx package in this image.
FROM runtime AS headers
COPY dockerbuild/build-headers.sh /build-headers.sh
RUN sh /build-headers.sh

FROM runtime AS base
WORKDIR /app
ENV LANG=C.UTF-8 YSNP_CONTAINER=1 DATA=/data TZ=Europe/Vienna \
    NGINX_STREAM_MODULE=builtin GEM_HOME=/app/gems \
    BUNDLE_FROZEN=true BUNDLE_PATH__SYSTEM=true BUNDLE_SILENCE_ROOT_WARNING=true \
    PATH="/app/gems/bin:${PATH}"
# Native extensions are compiled at first boot, including bcrypt, nio4r and Puma.
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates libseccomp2 openssl tzdata libffi8 libgmp10 libreadline8t64 libyaml-0-2 \
    build-essential dpkg-dev xz-utils pkg-config libssl-dev libyaml-dev zlib1g-dev libffi-dev libgmp-dev libpcre2-dev \
    && rm -rf /var/lib/apt/lists/* \
    && ldconfig && install -d -m 0700 /data \
    && ruby -rfiddle -ropenssl -rpsych -rzlib -e 'puts RUBY_DESCRIPTION'
COPY --from=headers /headers-more /opt/headers-more
COPY --from=headers /ngx_http_headers_more_filter_module.so /usr/lib/nginx/modules/
RUN printf '%s\n' 'load_module /usr/lib/nginx/modules/ngx_http_headers_more_filter_module.so;' \
    'events {}' 'stream {}' 'http { more_clear_headers Server; }' >/tmp/check.conf \
    && nginx -t -c /tmp/check.conf && rm /tmp/check.conf

FROM ${BASE_IMAGE} AS app
# Keep the probe outside /app so a development bind mount cannot hide it.
RUN --mount=type=bind,source=dockerbuild/healthcheck.c,target=/tmp/healthcheck.c \
    cc -std=c11 -Os -Wall -Wextra -Werror -s /tmp/healthcheck.c -o /usr/local/bin/ysnp-healthcheck
LABEL org.opencontainers.image.title="YouShallNotPass" \
      org.opencontainers.image.description="Self-hosted NGINX reverse proxy with a Ruby dashboard, automatic HTTPS, LDAP, TOTP, and TCP/UDP forwarding. Runs in Docker."
ARG GATE_REVISION=development
ENV GATE_REVISION=$GATE_REVISION
COPY app/ ./
RUN ruby --disable=all bin/compile_portal > lib/portal_templates.rb
USER 0:0
ENTRYPOINT ["/bin/sh", "/app/bin/init-data"]
VOLUME ["/data"]
EXPOSE 80 81 443
STOPSIGNAL SIGTERM
# Leave five seconds for execution and scheduling before the next :18/:48 slot.
HEALTHCHECK --interval=25s --timeout=35s --start-period=5m --retries=3 CMD ["/usr/local/bin/ysnp-healthcheck", "--scheduled"]
CMD ["bundle", "exec", "ruby", "bin/start"]
