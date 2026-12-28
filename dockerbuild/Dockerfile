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
# Keep the native toolchain for individual gem updates and cache recovery.
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates libseccomp2 openssl tzdata libffi8 libgmp10 libreadline8t64 libyaml-0-2 \
    build-essential dpkg-dev xz-utils pkg-config libssl-dev libyaml-dev zlib1g-dev libffi-dev libgmp-dev libpcre2-dev \
    && rm -rf /var/lib/apt/lists/* \
    && ldconfig && install -d -m 0700 /data \
    && ruby -rfiddle -ropenssl -rpsych -rzlib -e 'puts RUBY_DESCRIPTION'

FROM ${BASE_IMAGE} AS app
LABEL org.opencontainers.image.title="YouShallNotPass" \
      org.opencontainers.image.description="Self-hosted Angie OSS and Ruby reverse proxy with HTTP/3 upstreams, TCP/UDP streams, local accounts, TOTP, automatic HTTPS, Prometheus and signed application updates."
# Build on each target platform at the final runtime path. The Compose
# checkout hides /app, so store the completed tree outside that mount.
COPY app/Gemfile app/Gemfile.lock ./
COPY app/lib/gem_seed.rb ./lib/
RUN set -eu; \
    version="$(awk '/^BUNDLED WITH$/ {getline; print $1}' Gemfile.lock)"; \
    test -n "$version"; \
    gem install bundler --version "$version" --no-document --bindir "$GEM_HOME/bin"; \
    ruby -S bundle "_${version}_" install --jobs 2 --retry 3; \
    ruby -S bundle "_${version}_" check; \
    ruby -S bundle "_${version}_" exec ruby -rargon2 -rbcrypt -rsqlite3 -rnio -rpuma/puma_http11 -rnokogiri -rfiddle -e 'puts RUBY_DESCRIPTION'; \
    rm -rf "$GEM_HOME/cache"; \
    mkdir -p /opt/ysnp; \
    mv "$GEM_HOME" /opt/ysnp/gems; \
    ruby --disable=all -r./lib/gem_seed -e 'File.write(File.join(GemSeed::ROOT, GemSeed::STAMP), GemSeed.signature)'
ARG GATE_REVISION=development
ENV GATE_REVISION=$GATE_REVISION
COPY LICENSE /usr/share/doc/you-shall-not-pass/LICENSE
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
