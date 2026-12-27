# syntax=docker/dockerfile:1
ARG BASE_IMAGE=base
ARG RUBY_IMAGE=ruby:4.0-trixie
FROM ${RUBY_IMAGE} AS base
COPY dockerbuild/install-angie.sh /install-angie.sh
RUN sh /install-angie.sh && rm /install-angie.sh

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

FROM ${BASE_IMAGE} AS app
LABEL org.opencontainers.image.title="YouShallNotPass" \
      org.opencontainers.image.description="Self-hosted Angie OSS and Ruby reverse proxy with HTTP/3 upstreams, TCP/UDP streams, local accounts, TOTP, automatic HTTPS, Prometheus and signed application updates."
ARG GATE_REVISION=development
ENV GATE_REVISION=$GATE_REVISION
COPY dockerbuild/update-signing.pub /etc/ysnp-update-signing.pub
COPY app/ ./
RUN ruby --disable=all bin/compile_portal > lib/portal_templates.rb
USER 0:0
ENTRYPOINT ["/bin/sh", "/app/bin/init-data"]
VOLUME ["/data"]
EXPOSE 80 81 82 443 443/udp
STOPSIGNAL SIGTERM
HEALTHCHECK NONE
CMD ["bundle", "exec", "ruby", "bin/start"]
