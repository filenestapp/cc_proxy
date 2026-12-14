#!/bin/sh
set +x
set -eu
umask 077

base=/etc/ccproxy-exit
agent_init=/etc/init.d/ccproxy-exit-agent
relay_init=/etc/init.d/ccproxy-exit-relay
lock=/var/lock/ccproxy-exit-openwrt
singbox_version=1.14.4
singbox_sha=b95e25f921dc5e17a4cf13327243d1177642c7e35425bf5372862c477c359f56
frp_version=0.72.0
frp_sha=02180b857480302fd934e9ddbd50fe2f73229f99062f88756abc6de9df5e95cf

say() { printf '%s\n' "ccproxy-openwrt: $*" >&2; }
die() { say "error: $*"; exit 1; }
usage() { printf '%s\n' 'Usage: sh openwrt.sh [--cp HTTPS_URL] [--token-file FILE]'; }

cp_url=
input_token=
while [ "$#" -gt 0 ]; do
    case $1 in
        --cp) [ "$#" -ge 2 ] || die "--cp requires a URL"; cp_url=$2; shift 2 ;;
        --token-file) [ "$#" -ge 2 ] || die "--token-file requires a path"; input_token=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown option: $1" ;;
    esac
done

[ "$(id -u)" = 0 ] || die "run from a root shell on the router"
[ -f /etc/openwrt_release ] && [ "$(uname -m)" = aarch64 ] ||
    die "an ARM64 OpenWrt router is required"
board=$(cat /tmp/sysinfo/board_name 2>/dev/null || true)
[ "$board" = ariaboard,photonicat2 ] ||
    die "this installer is for Photonicat 2 factory OpenWrt"
for tool in ubus jsonfilter sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || die "required tool is missing: $tool"
done

if [ -z "$cp_url" ]; then
    printf '%s' 'Control-plane HTTPS URL: ' >/dev/tty
    IFS= read -r cp_url </dev/tty || die "no control-plane address entered"
fi
case $cp_url in
    *[!A-Za-z0-9.:/_~-]*) die "enter an HTTPS control-plane URL" ;;
esac
printf '%s\n' "$cp_url" | grep -Eq '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$' ||
    die "enter an HTTPS control-plane URL"
while [ "${cp_url%/}" != "$cp_url" ]; do cp_url=${cp_url%/}; done

if [ -n "$input_token" ]; then
    IFS= read -r token <"$input_token" || [ -n "${token:-}" ] || die "cannot read the Agent token"
else
    printf '%s' 'Agent token: ' >/dev/tty
    # BusyBox ash supports hidden input and restores terminal echo when the read ends.
    # shellcheck disable=SC3045
    IFS= read -rs token </dev/tty || die "no Agent token entered"
    printf '\n' >/dev/tty
fi
case "${token:-}" in ''|*[!A-Za-z0-9_-]*) die "invalid Agent token format" ;; esac

scratch=
stage=
previous=
switched=no
created_links=no
done_install=no

point_current_at() {
    ln -s "$1" "$base/.next-current" || return 1
    if ! mv -fT "$base/.next-current" "$base/current"; then
        rm -f "$base/.next-current"
        return 1
    fi
}

stop_if_present() {
    "$1" stop || ! "$1" running
}

cleanup() {
    result=$1
    trap - 0 HUP INT TERM
    if [ "$switched" = yes ] && [ "$done_install" = no ]; then
        "$agent_init" stop >/dev/null 2>&1 || true
        "$relay_init" stop >/dev/null 2>&1 || true
        if [ -n "$previous" ]; then
            if ! point_current_at "$previous" || ! "$agent_init" start; then
                say "could not restart the previous installation"
            fi
        else
            "$agent_init" disable >/dev/null 2>&1 || true
            rm -f "$base/current"
        fi
    fi
    if [ "$created_links" = yes ] && [ "$done_install" = no ]; then
        rm -f "$agent_init" "$relay_init"
    fi
    if [ -n "$stage" ]; then
        if [ "$(readlink "$base/current" 2>/dev/null || true)" != "${stage##*/}" ]; then
            rm -rf "$stage"
        fi
    fi
    if [ -n "$scratch" ]; then rm -rf "$scratch"; fi
    rmdir "$lock" || true
    exit "$result"
}

mkdir -p /var/lock
mkdir "$lock" 2>/dev/null || die "another installation is running; retry after it exits"
trap 'cleanup $?' 0
trap 'exit 1' HUP INT TERM

[ ! -L "$base" ] && [ ! -L "$base/state" ] && [ ! -e "$base/.next-current" ] &&
    [ ! -L "$base/.next-current" ] || die "installation paths contain an unexpected link or interrupted activation"
if [ -L "$base/current" ]; then
    previous=$(readlink "$base/current")
    printf '%s\n' "$previous" | grep -Eq '^payload\.[A-Za-z0-9]+$' ||
        die "existing install points outside its managed payload"
    [ -d "$base/$previous" ] && [ ! -L "$base/$previous" ] ||
        die "existing install has a missing or unexpected payload"
    [ "$(cat "$base/current/control-plane")" = "$cp_url" ] ||
        die "an existing installation uses a different control plane"
    [ "$(readlink "$agent_init")" = "$base/current/ccproxy-exit-agent" ] &&
        [ "$(readlink "$relay_init")" = "$base/current/ccproxy-exit-relay" ] ||
        die "an existing init script has been replaced"
elif [ -e "$base/current" ] || [ -e "$agent_init" ] || [ -L "$agent_init" ] ||
     [ -e "$relay_init" ] || [ -L "$relay_init" ]; then
    die "existing exit services need to be removed manually before this first install"
fi

lan_status=$(ubus call network.interface.lan status) || die "cannot read the LAN interface"
lan_proto=$(printf '%s' "$lan_status" | jsonfilter -e '@.proto')
[ "$lan_proto" = static ] || die "set a fixed LAN IPv4 in the factory UI"
lan_ip=$(printf '%s' "$lan_status" | jsonfilter -e '@["ipv4-address"][0].address')
case "$lan_ip" in ''|*[!0-9.]*) die "the LAN interface has no usable IPv4 address" ;; esac

if ! command -v curl >/dev/null 2>&1 || [ ! -s /etc/ssl/certs/ca-certificates.crt ]; then
    say "installing curl and CA certificates from the router's existing feeds"
    if command -v apk >/dev/null 2>&1; then
        apk update || die "could not refresh the router's software feeds"
        apk add curl ca-bundle || die "could not install HTTPS tools"
    elif command -v opkg >/dev/null 2>&1; then
        opkg update || die "could not refresh the router's software feeds"
        opkg install curl ca-bundle || die "could not install HTTPS tools"
    else
        die "curl and CA certificates are required"
    fi
fi

scratch=$(mktemp -d /tmp/ccproxy-openwrt.XXXXXX)
printf 'Authorization: Bearer %s\n' "$token" > "$scratch/auth"
unset token

https() {
    curl -q --fail --silent --show-error --proto '=https' --proto-redir '=https' \
        --tlsv1.2 --noproxy '*' --connect-timeout 15 --max-time 600 "$@"
}

cp_request() {
    local url=$1 destination=$2 code
    shift 2
    if [ -s "$base/control-plane-ca.pem" ]; then
        set -- --cacert "$base/control-plane-ca.pem" "$@"
    fi
    # Do not follow redirects on any control-plane request.
    code=$(https --interface "$lan_ip" --output "$destination" \
        --write-out '%{http_code}' "$@" "$cp_url$url") || return 1
    [ "$code" = 200 ]
}

sha_check() {
    printf '%s  %s\n' "$1" "$2" | sha256sum -c - >/dev/null ||
        die "SHA-256 verification failed for $2"
}

say "checking HTTPS from LAN source $lan_ip"
cp_request /install/manifest.json "$scratch/manifest" ||
    die "cannot reach the install manifest from the fixed LAN IPv4; check the factory WAN connection"
cp_request /agent/ips "$scratch/ips" --header "@$scratch/auth" ||
    die "the control plane did not accept the Agent token"
if [ -s "$scratch/ips" ]; then
    grep -Fxq "$lan_ip" "$scratch/ips" ||
        die "this host already has an egress pool without $lan_ip; its pool was left unchanged"
fi

agent_sha=$(jsonfilter -i "$scratch/manifest" -e '@.agent.digests["linux-arm64"]')
[ "${#agent_sha}" -eq 64 ] || die "the manifest has no ARM64 Agent digest"
case $agent_sha in *[!0-9a-f]*) die "invalid ARM64 Agent digest" ;; esac
[ "$(jsonfilter -i "$scratch/manifest" -e '@.singbox.version')" = "$singbox_version" ] &&
    [ "$(jsonfilter -i "$scratch/manifest" -e '@.frpc.version')" = "$frp_version" ] ||
    die "this installer expects sing-box $singbox_version and frp $frp_version"

say "downloading and verifying the ARM64 programs"
cp_request /install/agent/linux-arm64 "$scratch/agent" --header "@$scratch/auth" ||
    die "could not download the ARM64 Exit Agent"
sb_archive=sing-box-$singbox_version-linux-arm64-musl.tar.gz
frp_archive=frp_${frp_version}_linux_arm64.tar.gz
https --location --retry 2 --output "$scratch/$sb_archive" \
    "https://github.com/SagerNet/sing-box/releases/download/v$singbox_version/$sb_archive" ||
    die "could not download sing-box"
https --location --retry 2 --output "$scratch/$frp_archive" \
    "https://github.com/fatedier/frp/releases/download/v$frp_version/$frp_archive" ||
    die "could not download frpc"
sha_check "$agent_sha" "$scratch/agent"
sha_check "$singbox_sha" "$scratch/$sb_archive"
sha_check "$frp_sha" "$scratch/$frp_archive"

mkdir -p "$base/state"
chmod 700 "$base" "$base/state"
stage=$(mktemp -d "$base/payload.XXXXXX")
mkdir "$stage/bin"
cp "$scratch/agent" "$stage/bin/ccproxy-exit-agent"
tar -xzOf "$scratch/$sb_archive" "${sb_archive%.tar.gz}/sing-box" >"$stage/bin/sing-box"
tar -xzOf "$scratch/$frp_archive" "${frp_archive%.tar.gz}/frpc" >"$stage/bin/frpc"
chmod 700 "$stage/bin/ccproxy-exit-agent" "$stage/bin/sing-box" "$stage/bin/frpc"
printf '%s\n' "$cp_url" >"$stage/control-plane"
sed 's/^Authorization: Bearer //' "$scratch/auth" >"$stage/agent.token"
"$stage/bin/ccproxy-exit-agent" check-args --cp "$cp_url" --run --update off \
    --relay-frpc-config "$base/state/relay.toml" \
    --relay-frpc-ca "$base/state/relay-ca.pem" \
    --relay-frpc-restart-cmd "$relay_init restart" \
    --relay-frpc-stop-cmd "$relay_init stop" ||
    die "the downloaded Agent does not support the OpenWrt service arguments"
"$stage/bin/sing-box" version >/dev/null
"$stage/bin/frpc" --version >/dev/null

cat >"$stage/ccproxy-exit-agent" <<'AGENT_INIT'
#!/bin/sh /etc/rc.common
START=95
STOP=10
USE_PROCD=1

start_service() {
    local base=/etc/ccproxy-exit release cp
    release=$(readlink -f "$base/current") || return 1
    cp=$(cat "$release/control-plane") || return 1

    procd_open_instance
    procd_set_param command "$release/bin/ccproxy-exit-agent" \
        --cp "$cp" --token-file "$release/agent.token" \
        --state-dir "$base/state" --config "$base/state/sing-box.json" \
        --singbox "$release/bin/sing-box" --run --update off \
        --relay-frpc "$release/bin/frpc" \
        --relay-frpc-config "$base/state/relay.toml" \
        --relay-frpc-ca "$base/state/relay-ca.pem" \
        --relay-frpc-restart-cmd "/etc/init.d/ccproxy-exit-relay restart" \
        --relay-frpc-stop-cmd "/etc/init.d/ccproxy-exit-relay stop"
    if [ -s "$base/control-plane-ca.pem" ]; then
        procd_append_param command --cafile "$base/control-plane-ca.pem"
    fi
    procd_set_param respawn 3600 5 0
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}
AGENT_INIT

cat >"$stage/ccproxy-exit-relay" <<'RELAY_INIT'
#!/bin/sh /etc/rc.common
USE_PROCD=1

start_service() {
    local base=/etc/ccproxy-exit
    [ -s "$base/state/relay.toml" ] || return 0

    procd_open_instance
    procd_set_param command "$base/current/bin/frpc" -c "$base/state/relay.toml"
    procd_set_param respawn 3600 5 0
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}
RELAY_INIT
chmod 700 "$stage/ccproxy-exit-agent" "$stage/ccproxy-exit-relay"

if [ ! -s "$scratch/ips" ]; then
    say "registering the fixed LAN IPv4 on the empty egress host"
    cp_request /agent/report "$scratch/report" --header "@$scratch/auth" \
        --header 'Content-Type: application/json' --data "{\"local_egress_ipv4\":\"$lan_ip\"}" ||
        die "the control plane rejected local IPv4 registration"
    cp_request /agent/ips "$scratch/ips" --header "@$scratch/auth" ||
        die "could not verify the egress IP after registration"
    grep -Fxq "$lan_ip" "$scratch/ips" ||
        die "the control plane did not add $lan_ip; it may already belong to another exit"
fi

same_payload() {
    for file in control-plane agent.token bin/ccproxy-exit-agent bin/sing-box bin/frpc \
        ccproxy-exit-agent ccproxy-exit-relay; do
        cmp -s "$base/current/$file" "$stage/$file" || return 1
    done
}

if [ -n "$previous" ] && same_payload && "$agent_init" running; then
    "$agent_init" enable
    say "the same payload is already installed and running for $lan_ip"
    exit 0
fi

switched=yes
if [ -n "$previous" ]; then
    stop_if_present "$agent_init"
    stop_if_present "$relay_init"
else
    created_links=yes
    ln -s "$base/current/ccproxy-exit-agent" "$agent_init"
    ln -s "$base/current/ccproxy-exit-relay" "$relay_init"
fi
point_current_at "${stage##*/}"
"$agent_init" enable
"$agent_init" start
attempts=5
while [ "$attempts" -gt 0 ]; do
    if "$agent_init" running; then
        done_install=yes
        break
    fi
    attempts=$((attempts - 1))
    sleep 1
done
[ "$done_install" = yes ] || die "procd did not start the Exit Agent"
if [ -n "$previous" ]; then rm -rf "${base:?}/${previous:?}"; fi
say "installed and enabled the Exit Agent for $lan_ip"
say "the Agent starts STCP when the control plane assigns an active relay line"
