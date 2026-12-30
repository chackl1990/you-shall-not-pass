#!/bin/sh
# Opt-in local Docker integration test. Host prerequisites: Compose v2+ and
# Python 3 for inspecting JSON and streaming the exported image without files.
set +x
set -eu
cd -P -- "$(dirname -- "$0")/../.."
fail() { printf '%s\n' "$*" >&2; exit 1; }
if [ "$#" -ne 1 ] || [ "$1" != --run ]; then
    echo 'Usage: sh dockerbuild/test/rust_preview.sh --run' >&2
    echo 'Builds a disposable Rust preview with no host ports or data binds.' >&2
    exit 2
fi
command -v python3 >/dev/null || fail 'Python 3 required on the test host.'
if ! docker info >/dev/null 2>&1; then
    echo 'Docker daemon unavailable. Rust preview integration test skipped.' >&2
    exit 77
fi
unset COMPOSE_FILE COMPOSE_ENV_FILES COMPOSE_PROJECT_NAME COMPOSE_PROFILES COMPOSE_COMPATIBILITY
unset YSNP_RUST_ROUTING YSNP_RUST_METRICS YSNP_RUST_DATA ANGIE_PATCH
export COMPOSE_DISABLE_ENV_FILE=1 COMPOSE_REMOVE_ORPHANS=0
nonce=$(python3 -IB -c 'import secrets; print(secrets.token_hex(12))')
project=ysnp-smoke-$nonce
name=$project-test
image=ysnp-rust-test-$nonce:local
export YSNP_RUST_IMAGE="$image"
volume=${project}_updates
console_volume=${project}_console
gateway_volume=${project}_gateway
network=${project}_default
compose() { docker compose -p "$project" -f dockerbuild/rust/compose.yaml "$@"; }

# Inspect the resolved config before Docker is allowed to create anything.
# Compose run does not publish service ports without --service-ports.
compose config --format json | python3 -IB -c '
import json, sys
p=sys.argv[1]
c=json.load(sys.stdin)
s=c["services"]["angie"]
v=s["volumes"]
if (c["name"]!=p or set(c["services"])!={"angie"}
    or c["volumes"]!={k:{"name":p+"_"+k} for k in ("console","gateway","updates")}
    or set(c["networks"])!={"default"}
    or c["networks"]["default"]["name"]!=p+"_default"
    or c["networks"]["default"].get("external")
    or len(v)!=3 or not s["read_only"]
    or {(i["type"],i["source"],i["target"]) for i in v} != {("volume", k, "/var/lib/ysnp-"+k) for k in ("console","gateway","updates")}
    or s.get("image")!=sys.argv[2] or "build" in s
    or any(s.get(k) for k in ("privileged","network_mode","volumes_from","secrets","configs","devices"))):
    sys.exit("Unexpected Rust preview mounts or isolation settings")
' "$project" "$image"

# Refuse to reuse any existing object. Keep cleanup narrow even on failure.
if docker volume inspect "$gateway_volume" >/dev/null 2>&1; then fail 'Test name collision.'; fi
if docker volume inspect "$console_volume" >/dev/null 2>&1; then fail 'Test name collision.'; fi
for kind in container image volume network; do
    case "$kind" in
        container) resource=$name ;;
        image) resource=$image ;;
        volume) resource=$volume ;;
        network) resource=$network ;;
    esac
    if docker "$kind" inspect "$resource" >/dev/null 2>&1; then fail 'Test name collision.'; fi
done
image_id=''
cleanup() {
    set +e
    owner=$(docker container inspect --format '{{index .Config.Labels "ysnp.preview.test"}}' "$name" 2>/dev/null)
    if [ "$owner" = "$project" ]; then docker container rm -f "$name" >/dev/null; fi
    for resource in "$volume" "$console_volume" "$gateway_volume" "$network"; do
        if [ "$resource" = "$network" ]; then kind=network; else kind=volume; fi
        owner=$(docker "$kind" inspect --format '{{index .Labels "com.docker.compose.project"}}' "$resource" 2>/dev/null)
        if [ "$owner" = "$project" ]; then docker "$kind" rm "$resource" >/dev/null; fi
    done
    if [ -n "$image_id" ] && [ "$(docker image inspect --format '{{.Id}}' "$image" 2>/dev/null)" = "$image_id" ]; then
        docker image rm --no-prune "$image" >/dev/null
    fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
sh dockerbuild/rust/build.sh
image_id=$(docker image inspect --format '{{.Id}}' "$image")
compose run --no-deps -d -T --pull never --name "$name" --label "ysnp.preview.test=$project" angie >/dev/null
cid=$(docker container inspect --format '{{.Id}}' "$name")
actual=$(docker container inspect --format '{{index .Config.Labels "ysnp.preview.test"}} {{.Image}} {{.HostConfig.ReadonlyRootfs}} {{len .HostConfig.PortBindings}}' "$cid")
[ "$actual" = "$project $image_id true 0" ] || fail 'Unexpected container, root filesystem or published ports.'
mounts=$(docker container inspect --format '{{range .Mounts}}{{if ne .Type "tmpfs"}}{{.Type}} {{.Name}} {{.Destination}}{{println}}{{end}}{{end}}' "$cid")
[ "$(printf '%s\n' "$mounts" | LC_ALL=C sort)" = "volume $console_volume /var/lib/ysnp-console
volume $gateway_volume /var/lib/ysnp-gateway
volume $volume /var/lib/ysnp-updates" ] || fail 'Unexpected mount in test container.'

console() { docker exec --user 110:110 "$cid" /usr/local/bin/ysnp-management "$@"; }
deadline=$(( $(date +%s) + 30 ))
until console ready >/dev/null 2>&1; do
    [ "$(docker container inspect --format '{{.State.Running}}' "$cid")" = true ] || fail 'Preview exited before readiness.'
    [ "$(date +%s)" -lt "$deadline" ] || fail 'Angie or the management TLS endpoint did not become ready.'
    sleep 1
done
docker exec --user 112:112 "$cid" /usr/local/bin/ysnp-management http01 probe.test || fail 'Local HTTP-01 check failed.'
state=$(docker exec --user 0:0 "$cid" /usr/local/bin/ysnp-supervisor update status)
[ "$state" = '{"channel":"release","selected":null,"previous":null}' ] || fail 'Expected a fresh update selection.'
inventory=$(docker exec --user 0:0 "$cid" /usr/local/bin/ysnp-management inventory)
[ "$inventory" = '{}' ] || fail 'Expected a preview without gateway data.'

# Read tar metadata only. Never unpack the image or print its contents.
python3 -IB -c '
import pathlib, re, subprocess, sys, tarfile
required={"usr/local/bin/ysnp-"+name for name in
          ("management","certificates","relay","public","supervisor")}
allowed=required.copy()
required.add("opt/angie/usr/sbin/angie-debug")
forbidden=re.compile(r"^(sh|ash|dash|bash|zsh|ksh|busybox|ruby|gem|bundle|bundler|rustc|cargo)([0-9.]+)?$")
with subprocess.Popen(["docker","export",sys.argv[1]],stdout=subprocess.PIPE) as export:
    with tarfile.open(fileobj=export.stdout,mode="r|*") as archive:
        for member in archive:
            path=pathlib.PurePosixPath(member.name)
            if (path.parts[:1]==("data",) or forbidden.fullmatch(path.name)
                or (path.parts[:3]==("usr","local","bin") and len(path.parts)>3 and str(path) not in allowed)
                or path.name in ("gate.sqlite","master.key") or "gems" in path.parts
                or path.suffix in (".rb",".gem")
                or (path.parts[:2]==("opt","angie") and path.name.startswith("ysnp-"))):
                sys.exit("Forbidden runtime file in disposable preview")
            if member.isfile() and member.mode & 0o111:
                required.discard(str(path))
    while export.stdout.read(65536):
        pass
    export.stdout.close()
    if export.wait() or required:
        sys.exit("Incomplete export or missing runtime executables")
' "$cid"

# The raw single-use credential must never reach stdout, logs or an argument.
code=$(console token 2>/dev/null) || fail 'Could not issue a private console token.'
case "$code" in *[!0-9a-f]*) fail 'Unexpected console token encoding.' ;; esac
[ "${#code}" -eq 64 ] || fail 'Unexpected console token length.'
unset code
echo 'Rust Docker preview passed: isolated startup, readiness, update status, runtime files and token issuance.'
