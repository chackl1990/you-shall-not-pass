#!/bin/sh
# Use signed source indexes, without installing Debian's different Nginx binary.
set -eu
cd /tmp
# Enable source indexes on the image's existing Debian entries so deb and
# deb-src always share the same mirror, suite and Signed-By keyring.
sed -i -E 's/^Types:[[:blank:]]+deb[[:blank:]]*$/Types: deb deb-src/' /etc/apt/sources.list.d/debian.sources
cat >/etc/apt/sources.list.d/ysnp-sources.list <<'SOURCES'
deb-src [signed-by=/etc/apt/keyrings/nginx-archive-keyring.gpg] https://nginx.org/packages/debian/ trixie nginx
SOURCES
apt-get update
apt-get install -y --no-install-recommends build-essential dpkg-dev libpcre2-dev libssl-dev zlib1g-dev
apt-get source --only-source "nginx=$(dpkg-query -W -f='${Version}' nginx)" libnginx-mod-http-headers-more-filter
cd "nginx-$NGINX_VERSION"
set -- /tmp/libnginx-mod-http-headers-more-filter-*
test -f "$1/config"
cp -r "$1" /headers-more
./configure --with-compat --with-http_ssl_module --add-dynamic-module="$1"
make -j2 modules
cp objs/ngx_http_headers_more_filter_module.so /
