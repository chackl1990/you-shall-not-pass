#!/bin/sh
# Install the official Angie OSS packages in the Debian 13 build and CI images.
set -eu
arch=$(dpkg --print-architecture)
case "$arch" in amd64|arm64) ;; *) exit 1 ;; esac
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl gpg
install -d -m 0755 /etc/apt/keyrings
key=/etc/apt/keyrings/angie-signing.gpg
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl --fail --silent --show-error --location --proto '=https' \
    https://angie.software/keys/angie-signing.gpg -o "$work/key"
# Pin the primary fingerprint and restrict trust to the Angie repository.
gpg --homedir "$work" --batch --show-keys --with-colons "$work/key" >"$work/keys"
fingerprint=$(awk -F: '$1=="pub"{n++} $1=="fpr" && !f{f=$10} END{if(n==1) print f}' "$work/keys")
test "$fingerprint" = EB8EAF3D4EF1B1ECF34865A2617AB978CB849A76
install -m 0644 "$work/key" "$key"
printf '%s\n' "deb [arch=$arch signed-by=$key] https://download.en.angie.software/angie/debian/13 trixie main" \
    >/etc/apt/sources.list.d/angie.list
apt-get update -o APT::Update::Error-Mode=any
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends angie angie-module-headers-more
# Reject a package that is missing a required module before caching this base.
cat >"$work/check.conf" <<'CONF'
load_module /usr/lib/angie/modules/ngx_http_headers_more_filter_module.so;
events {}
stream {}
http {
  http3 on;
  metric_zone build_check:512k count;
  more_clear_headers Server;
  server {
    listen 127.0.0.1:19081;
    status_zone build_check;
    error_log stderr warn;
    error_log stderr debug format=json "filter=message:SSL server name:";
    error_log stderr info "filter=message:handshake rejected";
    metric build_check test=1 on=end;
    location /h2 { proxy_pass http://127.0.0.1:19082; proxy_http_version 2; }
    location /h3 { proxy_pass https://127.0.0.1:19082; proxy_http_version 3; }
    location /status { stub_status; }
    location = /native { api /status/http/; }
    location /private { auth_request /check; scgi_pass 127.0.0.1:19083; }
  }
}
CONF
/usr/sbin/angie-debug -t -c "$work/check.conf"
