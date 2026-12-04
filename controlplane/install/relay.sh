#!/bin/sh
# aifree managed relay installer for Linux.
# @@INSTALLER_DATA@@

set -eu
umask 077

fail() { printf 'Relay install: %s\n' "$*" >&2; exit 1; }

if [ "$(id -u)" != 0 ]; then
  exec sudo /bin/sh "$0" "$@"
fi
[ "$(uname -s)" = Linux ] || fail "a Linux host with systemd is required"
for tool in curl systemctl tar sha256sum flock install getent useradd; do
  command -v "$tool" >/dev/null || fail "$tool is required"
done
case "$(uname -m)" in
  x86_64) platform=linux-amd64 ;;
  aarch64|arm64) platform=linux-arm64 ;;
  *) fail "supported Linux CPUs are amd64 and arm64" ;;
esac

cp_url='' relay_id='' token_file='' ca_file=''
while [ "$#" -gt 0 ]; do
  [ "$#" -ge 2 ] || fail "missing value for $1"
  case "$1" in
    --cp) cp_url=$2 ;;
    --id) relay_id=$2 ;;
    --token-file) token_file=$2 ;;
    --ca-file) ca_file=$2 ;;
    *) fail "usage: relay.sh --cp HTTPS_URL --id ID [--token-file FILE] [--ca-file FILE]" ;;
  esac
  shift 2
done
cp_url=${cp_url%/}
printf '%s\n' "$cp_url" | grep -Eq '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$' ||
  fail "the control plane URL must use HTTPS"
printf '%s\n' "$relay_id" | grep -Eq '^[1-9][0-9]{0,17}$' || fail "invalid installation ID"
[ -z "$ca_file" ] || [ -r "$ca_file" ] || fail "cannot read the control plane CA"

prefix=/opt/ccproxy-relay
settings=/etc/ccproxy-relay
state=/var/lib/ccproxy-relay
[ ! -L "$prefix" ] && [ ! -L "$settings" ] || fail "relay install paths must be directories"
install -d -m 0700 "$settings"
exec 9>"$settings/install.lock"
flock 9
if [ -f "$settings/target" ]; then
  [ "$(cat "$settings/target")" = "$(printf '%s\n%s\n' "$cp_url" "$relay_id")" ] ||
    fail "this server is already bound to another relay installation"
fi

temp=$(mktemp -d)
terminal=no
cleanup() {
  [ "$terminal" = no ] || stty echo </dev/tty
  rm -rf "$temp"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

ticket=
if [ -n "$token_file" ]; then
  IFS= read -r ticket < "$token_file" || [ -n "$ticket" ] || fail "empty installation code file"
elif [ -f "$settings/install-code" ]; then
  IFS= read -r ticket < "$settings/install-code"
else
  [ -r /dev/tty ] || fail "provide the installation code in a private --token-file"
  printf 'Paste the relay installation code: ' >/dev/tty
  stty -echo </dev/tty
  terminal=yes
  IFS= read -r ticket </dev/tty
  stty echo </dev/tty
  terminal=no
  printf '\n' >/dev/tty
fi
printf '%s\n' "$ticket" | grep -Eq '^ri_[A-Za-z0-9_-]{43}$' || fail "invalid installation code"

download() {
  if [ -n "$ca_file" ]; then
    set -- --cacert "$ca_file" "$@"
  fi
  curl -q --proto '=https' --proto-redir '=https' --tlsv1.2 -fsS --max-time 120 "$@"
}

verify() {
  [ -f "$1" ] && [ "$(sha256sum "$1" | cut -d' ' -f1)" = "$2" ]
}

digest=$(agent_sha256 "$platform")
archive=$(frpc_asset_file "$platform")
frp_digest=$(frpc_asset_sha256 "$platform")
[ -n "$digest" ] && [ -n "$archive" ] && [ -n "$frp_digest" ] || fail "missing checksums for $platform"
release="$prefix/$AGENT_VERSION"
if ! verify "$release/agent" "$digest"; then
  [ ! -e "$release" ] || fail "the installed Agent digest does not match this release"
  # The scoped node credential permits a reinstall after the installation code was claimed.
  bearer=$ticket
  if [ -f "$state/identity.json" ]; then
    node_key=$(sed -n 's/.*"node_key":"\(rn_[A-Za-z0-9_-]*\)".*/\1/p' "$state/identity.json")
    if printf '%s\n' "$node_key" | grep -Eq '^rn_[A-Za-z0-9_-]{43}$'; then bearer=$node_key; fi
  fi
  printf 'header = "Authorization: Bearer %s"\n' "$bearer" |
    download --config - "$cp_url/install/relay-agent/$relay_id/$platform" -o "$temp/agent" ||
    fail "Agent download failed; check the installation code"
  verify "$temp/agent" "$digest" || fail "Agent checksum mismatch"
  download -L "$FRPC_BASE_URL/$archive" -o "$temp/frp.tar.gz"
  verify "$temp/frp.tar.gz" "$frp_digest" || fail "frp archive checksum mismatch"
  tar -xzf "$temp/frp.tar.gz" -C "$temp" "${archive%.tar.gz}/frps" "${archive%.tar.gz}/frpc"
  chmod 0755 "$temp/agent"
  "$temp/agent" relay-node --check --cp "$cp_url" --id "$relay_id" \
    --ticket-file "$settings/install-code" --state-dir "$state" --frps "$release/frps" --frpc "$release/frpc" ||
    fail "the downloaded Agent does not support relay installation"
  install -d -m 0755 "$prefix"
  stage=$(mktemp -d "$prefix/.install.XXXXXXXX")
  install -m 0755 "$temp/agent" "$stage/agent"
  install -m 0755 "$temp/${archive%.tar.gz}/frps" "$stage/frps"
  install -m 0755 "$temp/${archive%.tar.gz}/frpc" "$stage/frpc"
  chmod 0755 "$stage"
  mv "$stage" "$release"
fi

printf '%s\n' "$ticket" >"$temp/install-code"
printf '%s\n%s\n' "$cp_url" "$relay_id" >"$temp/target"
service_user=ccproxy-relay
if ! getent passwd "$service_user" >/dev/null; then
  nologin=$(command -v nologin) || fail "nologin is required"
  useradd --system --user-group --no-create-home --home-dir /nonexistent --shell "$nologin" "$service_user"
fi
case "$(getent passwd "$service_user")" in
  *:/nonexistent:*/nologin) ;;
  *) fail "$service_user is already used by a different account" ;;
esac
[ "$(id -u "$service_user")" -ne 0 ] && [ "$(id -gn "$service_user")" = "$service_user" ] ||
  fail "invalid relay service account"
install -m 0600 "$temp/target" "$settings/target"
install -m 0640 -g "$service_user" "$temp/install-code" "$settings/install-code"
install -d -m 0750 -g "$service_user" "$settings"
ca_flag=''
if [ -n "$ca_file" ]; then
  install -m 0640 -g "$service_user" "$ca_file" "$settings/control-ca.pem"
fi
if [ -f "$settings/control-ca.pem" ]; then
  ca_flag="--ca-file $settings/control-ca.pem"
fi
cat >"$temp/ccproxy-relay.service" <<EOF
[Unit]
Description=aifree managed relay Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$service_user
Group=$service_user
StateDirectory=ccproxy-relay
StateDirectoryMode=0700
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ExecStart=$release/agent relay-node --cp $cp_url --id $relay_id --ticket-file $settings/install-code --state-dir $state --frps $release/frps --frpc $release/frpc $ca_flag
Restart=on-failure
RestartSec=8

[Install]
WantedBy=multi-user.target
EOF
unit=/etc/systemd/system/ccproxy-relay.service
if [ -f "$unit" ] && cmp -s "$temp/ccproxy-relay.service" "$unit"; then
  systemctl enable --now ccproxy-relay.service
else
  install -m 0644 "$temp/ccproxy-relay.service" "$unit"
  systemctl daemon-reload
  systemctl enable ccproxy-relay.service
  systemctl restart ccproxy-relay.service
fi
printf 'Relay Agent started. Check Relay route in the control plane.\n'
