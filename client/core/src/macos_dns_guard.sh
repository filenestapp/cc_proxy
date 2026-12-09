# The tunnel supervisor owns stdin. EOF releases this anchor and its PF enable reference,
# even if the supervisor exits without running its destructors.
set -eu
pf=/sbin/pfctl
anchor="com.apple/000.aifree-dns-$$"
token=
cleanup() {
    "$pf" -a "$anchor" -q -F rules >/dev/null 2>&1 || :
    if [ -n "$token" ]; then "$pf" -X "$token" >/dev/null 2>&1 || :; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

if ! "$pf" -sr | /usr/bin/grep -Fq 'anchor "com.apple/*"'; then
    echo "The system PF rules do not include the Apple filter anchor" >&2
    exit 1
fi
"$pf" -q -a "$anchor" -f - <<RULES
block drop out quick on ! $1 inet proto { tcp udp } from any to ! 127.0.0.0/8 port { 53 853 }
block drop out quick on ! $1 inet6 proto { tcp udp } from any to ! ::1 port { 53 853 }
RULES
result=$("$pf" -E 2>&1)
token=$(printf '%s\n' "$result" | /usr/bin/awk '/Token[[:space:]]*:/ { print $NF; exit }')
if [ -z "$token" ]; then echo "PF did not return an enable token" >&2; exit 1; fi
printf 'ready\n'
IFS= read -r unused || :
