# syntax=docker/dockerfile:1
ARG BASE_IMAGE=base
FROM ruby:4.0.10-slim-trixie@sha256:eaecebca63205af55a09292294e4d2421c20b07ae5ee7192ae6a9c3f7aff07f5 AS ruby
WORKDIR /app
ENV BUNDLE_FROZEN=true BUNDLE_PATH__SYSTEM=true
RUN ruby --disable=all -e 'abort unless RUBY_VERSION == "4.0.10"; puts RUBY_DESCRIPTION'

FROM ruby AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential curl libssl-dev libyaml-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*
# Local assets only. Integrity checked against the npm package manifest.
RUN curl -fsSL --retry 3 https://registry.npmjs.org/@tabler/core/-/core-1.8.5.tgz -o tabler.tgz \
    && echo 'b5d0306089610c81735302674e62f13566412a4d75e3c361d160ab371b819f6c2f493c9a84c656d2e81a328e0205f1f55316bb0811f514d76b7266430f0c37c9  tabler.tgz' | sha512sum -c - \
    && mkdir public && tar -xzf tabler.tgz --strip-components=3 -C public \
        package/dist/css/tabler.min.css package/dist/js/tabler.min.js
COPY Gemfile Gemfile.lock ./
# Use Ruby's bundled Fiddle, including its native extension. Fail the build
# if the base image or Bundler ever selects a different copy.
RUN ruby -rfiddle -e 'puts $LOADED_FEATURES.grep(%r{/fiddle[.]so$}).fetch(0)' > /tmp/base-fiddle \
    && gem install --conservative --no-document bundler -v 4.0.24 \
    && bundle _4.0.24_ install --jobs 3 --retry 3 \
    && bundle _4.0.24_ exec ruby -rfiddle -e 'abort unless $LOADED_FEATURES.grep(%r{/fiddle[.]so$}).fetch(0) == File.read("/tmp/base-fiddle").strip; puts "Using base image Fiddle #{Fiddle::VERSION}"' \
    && rm -rf /usr/local/bundle/cache

FROM ruby AS base
ENV YSNP_CONTAINER=1 DATA=/data TZ=Europe/Vienna \
    NGINX_STREAM_MODULE=/usr/lib/nginx/modules/ngx_stream_module.so
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates nginx libnginx-mod-http-headers-more-filter libnginx-mod-stream libcap2-bin libseccomp2 openssl tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 gate && useradd --uid 10001 --gid gate --no-create-home --home-dir /data gate \
    && install -d -o gate -g gate -m 0700 /data \
    && setcap cap_net_bind_service=ep /usr/sbin/nginx \
    && setcap cap_net_bind_service=ep "$(readlink -f "$(command -v ruby)")"
COPY --from=build /usr/local/bundle /usr/local/bundle
COPY --from=build /app/public/ public/

FROM ${BASE_IMAGE} AS app
LABEL org.opencontainers.image.title="YouShallNotPass" \
      org.opencontainers.image.description="Self-hosted NGINX reverse proxy with a Ruby dashboard, automatic HTTPS, LDAP, TOTP, and TCP/UDP forwarding. Runs in Docker."
ARG GATE_REVISION=development
ENV GATE_REVISION=$GATE_REVISION
COPY . .
RUN ruby --disable=all bin/compile_portal > lib/portal_templates.rb
USER 10001:10001
VOLUME ["/data"]
EXPOSE 80 81 443
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=5s --start-period=45s --retries=3 CMD ["ruby", "--disable=all", "/app/bin/healthcheck"]
CMD ["bundle", "exec", "ruby", "bin/start"]
