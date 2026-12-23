#!/bin/sh
# Federate examples/group with servers that are not Mastodon.
#
#   scripts/interop/run.sh [--keep]
#
# Ojak grew up beside a server that does as Mastodon does, and every other
# test of it speaks to itself. This runs GoToSocial, Misskey and Lemmy beside
# the group, has their people join it and post to it through their own APIs,
# and asks what came of it. Needs a container runtime, openssl and python3;
# leaves nothing behind unless --keep is given.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/ojak-interop.XXXXXX")
compose() { docker compose -f "$work/compose.yml" "$@"; }
finish() {
  if [ "${keep:-}" ]; then echo "==> Left running, in $work"; return; fi
  compose down -v >/dev/null 2>&1 || true
  rm -rf "$work"
}
keep=
[ "${1:-}" = --keep ] && keep=1
trap finish EXIT
cp "$here/compose.yml" "$work"

mkdir "$work/certs"
cd "$work/certs"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=ojak interop CA" \
  -keyout ca-key.pem -out ca.pem 2>/dev/null
printf 'subjectAltName=DNS:group.test,DNS:gts.test,DNS:misskey.test,DNS:lemmy.test\n' > ext
openssl req -newkey rsa:2048 -nodes -subj "/CN=group.test" -keyout leaf-key.pem -out leaf.csr 2>/dev/null
openssl x509 -req -in leaf.csr -days 2 -CA ca.pem -CAkey ca-key.pem -CAcreateserial \
  -extfile ext -out leaf.pem 2>/dev/null
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out group.pem 2>/dev/null
openssl pkey -in group.pem -pubout -out group.pub.pem
# Throwaway, and read by containers that run as other users.
cp ca.pem bundle.crt
chmod 644 ./*
cd "$work"

{
  printf '{\n\tadmin off\n\tauto_https off\n}\n'
  for site in group:8080 gts:8080 misskey:3000; do
    printf '%s.test:443 {\n\ttls /certs/leaf.pem /certs/leaf-key.pem\n\treverse_proxy %s\n}\n' "${site%:*}" "$site"
  done
  printf 'lemmy.test:443 {\n\ttls /certs/leaf.pem /certs/leaf-key.pem\n\treverse_proxy lemmy:8536\n}\n'
} > Caddyfile
printf 'CREATE DATABASE misskey;\nCREATE DATABASE lemmy;\n' > databases.sql
cat > misskey.yml <<'YML'
url: https://misskey.test/
port: 3000
db: {host: db, port: 5432, db: misskey, user: postgres, pass: interop}
dbReplications: false
redis: {host: redis, port: 6379}
id: aidx
allowedPrivateNetworks: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]
YML
cat > lemmy.hjson <<'HJSON'
{
  hostname: "lemmy.test"
  bind: "0.0.0.0"
  tls_enabled: true
  database: { uri: "postgres://postgres:interop@db:5432/lemmy" }
  setup: { admin_username: "lem", admin_password: "interop-password", site_name: "lemmy" }
}
HJSON

echo "==> Building the group"
docker run --rm -v "$root:/src:ro" -v ojak-interop-target:/target -v ojak-interop-cargo:/usr/local/cargo/registry \
  -e CARGO_TARGET_DIR=/target -w /src rust:1.99-slim-trixie \
  sh -c 'cargo build --locked -q -p ojak-example-group && cat /target/debug/ojak-example-group' > ojak-example-group
chmod 755 ojak-example-group

echo "==> Starting"
compose up -d --quiet-pull >/dev/null 2>&1
python3 "$here/interop.py" "$work"
