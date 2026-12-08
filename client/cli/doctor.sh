#!/usr/bin/env bash
# Read-only connectivity checks, including on hosts without aifree.
set -u
set -o pipefail
export LC_ALL=C

server=${AIFREE_CONTROL_PLANE_URL:-https://cp.aifree.sg}
case ${1:-} in
  --help|-h)
    printf 'Usage: bash doctor.sh [--server URL]\n'
    exit 0
    ;;
  --server)
    if [ "$#" -ne 2 ]; then printf 'Expected a control-plane URL.\n' >&2; exit 2; fi
    server=$2
    ;;
  '')
    ;;
  *)
    printf 'Usage: bash doctor.sh [--server URL]\n' >&2
    exit 2
    ;;
esac
case "$server" in
  *@*|*\?*|*\#*|*[[:space:]]*)
    printf 'Expected a URL without credentials, query parameters, or fragments.\n' >&2
    exit 2
    ;;
  https://*|http://*) ;;
  *) printf 'Expected an HTTPS or HTTP control-plane URL.\n' >&2; exit 2 ;;
esac

printf 'aifree network diagnostics\n'
os=$(uname -s)
printf 'System: %s %s\n' "$os" "$(uname -m)"
if [ "$os" = Linux ]; then
  if [ -c /dev/net/tun ]; then printf 'TUN device: present\n'
  else printf 'TUN device: missing\n'; fi
fi
if [ -n "${HTTP_PROXY:-}${HTTPS_PROXY:-}${ALL_PROXY:-}${http_proxy:-}${https_proxy:-}${all_proxy:-}" ]; then
  printf 'Proxy environment: configured\n'
else
  printf 'Proxy environment: clear\n'
fi
if command -v aifree >/dev/null 2>&1; then
  printf 'aifree command: present. Run aifree doctor for session and exit checks.\n'
else
  printf 'aifree command: unavailable\n'
fi
if ! command -v curl >/dev/null 2>&1; then
  printf 'Control plane: skipped (curl is unavailable)\n'
  exit 1
fi

# curl's phase timings are cumulative. Ignore user curl configuration and explicit HTTP proxies.
metrics=$(curl -q --noproxy '*' --proto '=https,http' --connect-timeout 5 --max-time 8 \
  -sS -o /dev/null -w '%{http_code} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer} %{remote_ip}\n' \
  --url "${server%/}/healthz" 2>/dev/null)
code=$?
read -r status dns tcp tls response peer <<METRICS
$metrics
METRICS

if [ "$code" -ne 0 ]; then
  case "$code" in
    6) stage='DNS resolution' ;;
    7) stage='TCP connection' ;;
    35|51|58|60|77|83|90|91) stage='TLS validation or handshake' ;;
    28)
      stage=$(awk -v d="${dns:-0}" -v c="${tcp:-0}" -v s="${tls:-0}" -v https="${server#https://}" -v url="$server" \
        'BEGIN {if (d+0==0) print "DNS resolution"; else if (c+0==0) print "TCP connection"; else if (https!=url && s+0==0) print "TLS handshake"; else print "HTTP response"}')
      ;;
    *) stage='HTTP request' ;;
  esac
  printf 'Control plane: %s failed (curl %d)\n' "$stage" "$code"
  exit 1
fi

printf 'Control plane: HTTP %s\n' "$status"
awk -v d="$dns" -v c="$tcp" -v s="$tls" -v r="$response" \
  'BEGIN {printf "DNS: %.0f ms\nTCP: %.0f ms\n", 1000*d, 1000*(c-d); if (s>0) printf "TLS: %.0f ms\n", 1000*(s-c); printf "HTTP first response: %.0f ms\n", 1000*(r-(s>0?s:c))}'
if [ "$os" = Linux ] && command -v ip >/dev/null 2>&1 && [ -n "$peer" ]; then
  iface=$(ip route get "$peer" 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1);exit}}')
  if [ "$iface" = tun-aifree ]; then
    printf 'Control-plane route: points into the aifree TUN\n'
  elif [ -n "$iface" ]; then
    printf 'Control-plane route: available via the system routing table\n'
  else
    printf 'Control-plane route: could not be verified\n'
  fi
fi
case "$status" in 2[0-9][0-9]) exit 0 ;; *) exit 1 ;; esac
