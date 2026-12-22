#!/bin/sh
# Use signed source indexes, without installing Debian's different Nginx binary.
set -eu
cd /tmp
cat >/etc/apt/sources.list.d/ysnp-sources.list <<'SOURCES'
deb-src [signed-by=/etc/apt/keyrings/nginx-archive-keyring.gpg] https://nginx.org/packages/debian/ trixie nginx
deb-src [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://deb.debian.org/debian trixie main
SOURCES
apt-get update
apt-get install -y --no-install-recommends build-essential dpkg-dev libpcre2-dev libssl-dev zlib1g-dev
apt-get source --only-source "nginx=$(dpkg-query -W -f='${Version}' nginx)" libnginx-mod-http-headers-more-filter
cd "nginx-$NGINX_VERSION"
set -- /tmp/libnginx-mod-http-headers-more-filter-*
test -f "$1/config"
./configure --with-compat --with-http_ssl_module --add-dynamic-module="$1"
make -j2 modules
cp objs/ngx_http_headers_more_filter_module.so /
