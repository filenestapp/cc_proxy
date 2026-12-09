#!/bin/sh
# aifree managed relay installer for Linux and macOS.
# @@INSTALLER_DATA@@

set -eu
umask 077

fail() { printf 'Relay install: %s\n' "$*" >&2; exit 1; }

if [ "$(id -u)" != 0 ]; then
  exec sudo /bin/sh "$0" "$@"
fi
kernel=$(uname -s)
case "$kernel" in
  Linux) platform_tools='systemctl sha256sum flock getent useradd' ;;
  Darwin) platform_tools='launchctl lockf dscl plutil shasum' ;;
  *) fail "a Linux host with systemd or a macOS host is required" ;;
esac
for tool in curl tar install $platform_tools; do
  command -v "$tool" >/dev/null || fail "$tool is required"
done
case "$kernel:$(uname -m)" in
  Linux:x86_64) platform=linux-amd64 ;;
  Linux:aarch64|Linux:arm64) platform=linux-arm64 ;;
  Darwin:x86_64) platform=darwin-amd64 ;;
  Darwin:arm64) platform=darwin-arm64 ;;
  *) fail "supported CPUs are amd64 and arm64" ;;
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
service_user=ccproxy-relay
if [ "$kernel" = Darwin ]; then
  state=/var/db/ccproxy-relay
  service_user=_ccproxyrelay
fi
[ ! -L "$prefix" ] && [ ! -L "$settings" ] && [ ! -L "$state" ] || fail "relay install paths must be directories"
install -d -m 0700 "$settings"
exec 9>"$settings/install.lock"
if [ "$kernel" = Darwin ]; then lockf 9; else flock 9; fi
if [ -f "$settings/target" ]; then
  [ "$(cat "$settings/target")" = "$(printf '%s\n%s\n' "$cp_url" "$relay_id")" ] ||
    fail "this server is already bound to another relay installation"
fi

temp=$(mktemp -d "${TMPDIR:-/tmp}/ccproxy-relay-install.XXXXXXXX")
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
  curl -q --proto '=https' --proto-redir '=https' --tlsv1.2 -fsS --connect-timeout 12 --max-time 180 --retry 1 "$@"
}

verify() {
  [ -f "$1" ] || return 1
  if [ "$kernel" = Darwin ]; then
    checksum=$(shasum -a 256 "$1")
  else
    checksum=$(sha256sum "$1")
  fi
  [ "${checksum%% *}" = "$2" ]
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
  printf 'Downloading relay Agent for %s...\n' "$platform"
  printf 'header = "Authorization: Bearer %s"\n' "$bearer" |
    download --config - "$cp_url/install/relay-agent/$relay_id/$platform" -o "$temp/agent" ||
    fail "Agent download failed. Check HTTPS access to the control plane and the installation code."
  verify "$temp/agent" "$digest" || fail "Agent checksum mismatch"
  printf 'Downloading FRP dependencies for %s...\n' "$platform"
  if ! download -L "https://downloads.aifree.sg/dependencies/frp/$archive" -o "$temp/frp.tar.gz" ||
      ! verify "$temp/frp.tar.gz" "$frp_digest"; then
    printf 'Trying the upstream FRP archive...\n'
    download -L "$FRPC_BASE_URL/$archive" -o "$temp/frp.tar.gz" || fail "FRP download failed"
  fi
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

prepare_mac_account() {
  account="/Users/$service_user"
  group="/Groups/$service_user"
  shell=/usr/bin/false
  if ! id "$service_user" >/dev/null 2>&1; then
    if dscl . -read "$account" >/dev/null 2>&1 || dscl . -read "$group" >/dev/null 2>&1; then
      fail "$service_user is already used by a different account or group"
    fi
    dscl . -list /Users UniqueID >"$temp/used-ids"
    dscl . -list /Groups PrimaryGroupID >>"$temp/used-ids"
    service_id=$(awk '{ used[$NF] = 1 } END { for (id=499; id >= 400; id--) if (!used[id]) { print id; exit } }' "$temp/used-ids")
    [ -n "$service_id" ] || fail "no free macOS service account ID"
    if ! {
      dscl . -create "$group" PrimaryGroupID "$service_id" &&
      dscl . -create "$group" RealName "aifree Relay Agent" &&
      dscl . -create "$account" UniqueID "$service_id" &&
      dscl . -create "$account" PrimaryGroupID "$service_id" &&
      dscl . -create "$account" RealName "aifree Relay Agent" &&
      dscl . -create "$account" NFSHomeDirectory /var/empty &&
      dscl . -create "$account" UserShell "$shell" &&
      dscl . -create "$account" Password '*' &&
      dscl . -create "$account" IsHidden 1
    }; then
      dscl . -delete "$account" >/dev/null 2>&1 || :
      dscl . -delete "$group" >/dev/null 2>&1 || :
      fail "could not create the macOS relay service account"
    fi
  fi
  [ "$(dscl . -read "$account" UserShell)" = "UserShell: $shell" ] &&
    [ "$(dscl . -read "$account" NFSHomeDirectory)" = "NFSHomeDirectory: /var/empty" ] ||
    fail "$service_user is already used by a different account"
}

if [ "$kernel" = Darwin ]; then
  prepare_mac_account
else
  if ! getent passwd "$service_user" >/dev/null; then
    nologin=$(command -v nologin) || fail "nologin is required"
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell "$nologin" "$service_user"
  fi
  case "$(getent passwd "$service_user")" in
    *:/nonexistent:*/nologin) ;;
    *) fail "$service_user is already used by a different account" ;;
  esac
fi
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
if [ "$kernel" = Linux ]; then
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
else
  install -d -m 0700 -o "$service_user" -g "$service_user" "$state"
  label=com.ccproxy.relay
  service="system/$label"
  plist="/Library/LaunchDaemons/$label.plist"
  ca_args=''
  if [ -f "$settings/control-ca.pem" ]; then
    ca_args="<string>--ca-file</string><string>$settings/control-ca.pem</string>"
  fi
  cat >"$temp/relay.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$label</string>
  <key>ProgramArguments</key>
  <array>
    <string>$release/agent</string><string>relay-node</string>
    <string>--cp</string><string>$cp_url</string>
    <string>--id</string><string>$relay_id</string>
    <string>--ticket-file</string><string>$settings/install-code</string>
    <string>--state-dir</string><string>$state</string>
    <string>--frps</string><string>$release/frps</string>
    <string>--frpc</string><string>$release/frpc</string>
    $ca_args
  </array>
  <key>UserName</key><string>$service_user</string>
  <key>GroupName</key><string>$service_user</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>8</integer>
  <key>Umask</key><integer>63</integer>
  <key>StandardOutPath</key><string>$state/agent.log</string>
  <key>StandardErrorPath</key><string>$state/agent.log</string>
</dict></plist>
EOF
  plutil -lint "$temp/relay.plist" >/dev/null
  launchctl enable "$service"
  if [ -f "$plist" ] && cmp -s "$temp/relay.plist" "$plist"; then
    if ! launchctl print "$service" >/dev/null 2>&1; then
      launchctl bootstrap system "$plist"
    fi
  else
    if [ -f "$plist" ]; then cp -p "$plist" "$temp/previous.plist"; fi
    if launchctl print "$service" >/dev/null 2>&1; then launchctl bootout "$service"; fi
    install -m 0644 "$temp/relay.plist" "$plist"
    if ! launchctl bootstrap system "$plist"; then
      if [ -f "$temp/previous.plist" ]; then
        install -m 0644 "$temp/previous.plist" "$plist"
        launchctl bootstrap system "$plist" || fail "could not restore the previous relay service"
      else
        rm "$plist"
      fi
      fail "could not start the macOS relay service"
    fi
  fi
fi
printf 'Relay Agent started. Check Relay route in the control plane.\n'
