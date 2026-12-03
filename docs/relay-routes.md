# Relay routes

A relay route gives an assigned exit host a second way to receive selected
client traffic. The client keeps the same assigned sing-box exit and public
exit IPv4. Direct mode remains available.

This guide covers one relay ingress and one exit host. Start with an isolated
test exit. Keep credentials, CA files, observer JSON, and raw frpc
configuration out of tickets, chat, source control, and logs.

## Components

The relay ingress runs frps with TLS and token authentication. The exit Agent
runs a dedicated frpc service that registers one STCP mapping for each assigned
user and one probe-only mapping. A selected desktop client runs its own STCP
visitor on loopback. An observer next to frps measures the probe-only STCP
mapping.

The exit Agent's relay frpc is separate from XTCP. The Unix installer installs
the pinned frpc binary and an inactive relay service for public-entry and XTCP
exits. On Windows the installer registers the demand-start CCProxyExitRelayFrpc scheduled task. The Agent starts it only after it writes a relay configuration.

## Set up one relay ingress

Run frps on a host with a stable DNS name or IPv4 address. Configure a TLS
certificate whose name matches tls_server_name. Use a dedicated high-entropy
frps authentication token. Open the configured TCP port from intended clients
and exit hosts.

Install or rerun the current exit installer on the target exit host. Rerun is
required for hosts installed before relay support. The installer verifies the
pinned frpc archive before use and installs the dedicated relay service
definition. It does not start relay forwarding until the control plane enables
a relay line.

On Linux, inspect the Agent and relay service.

    systemctl status ccproxy-exit-agent.service ccproxy-exit-relay-frpc.service
    journalctl -u ccproxy-exit-agent.service -u ccproxy-exit-relay-frpc.service -f

On macOS, inspect the Agent and relay logs in the exit-node log directory. The
relay service is loaded by the Agent only after a relay route becomes available.

A dedicated frps ingress can use the following TOML. Supply its token in the
service environment and use the certificate and private key provisioned for
the relay hostname. The occupied control port is the only allowed ordinary
proxy port. STCP mappings do not allocate public user ports.

```toml
bindPort = 7003
proxyBindAddr = "127.0.0.1"
allowPorts = [{ single = 7003 }]
auth.method = "token"
auth.token = "{{ .Envs.FRP_AUTH_TOKEN }}"
transport.tls.force = true
transport.tls.certFile = "/etc/frp/relay.pem"
transport.tls.keyFile = "/etc/frp/relay.key"
```

## Add and activate the line

In the operator console, open the exit host and add a relay line.

| Field | Value |
| --- | --- |
| Name | Route name shown to eligible clients |
| Region | Optional display region |
| Relay host | frps DNS name or IPv4 address |
| Relay port | frps TCP port |
| TLS server name | Certificate name presented by frps |
| CA certificate | PEM CA that verifies the frps certificate |
| Authentication token | The frps token |
| Proxy name | Unique relay mapping prefix for this exit |

Save the line and wait for the exit Agent to report ready. Ready means frpc
registered every current user mapping and the probe mapping. Pending means the
Agent has not completed registration. Failed means the Agent rejected or could
not activate the current configuration. Disabled removes the line from device
selection.

Changing a line increments its revision. The Agent and observer discard older
state. A user moved to another exit receives only that exit's relay route.

## Select a route on a client

Sign in and select Direct or the named Relay line before or during a connection in the desktop
route control. A relay option is selectable only after the exit reports ready.

Direct uses the existing public-entry path or XTCP peer-to-peer path. A
successful XTCP path displays P2P direct. Relay uses the client's local STCP
visitor and the configured ingress. The client confirms the selected route
before reporting it effective. If setup fails, matching traffic remains blocked
until the user retries or explicitly selects Direct. It does not fall back to
the ordinary local network.

The choice is stored per signed-in device. Selecting Direct again stops the
relay visitor and restores the direct route.

## Topology and latency

| Reading | What it measures |
| --- | --- |
| Device to relay | TLS handshake with the configured relay, verified against its certificate authority |
| Relay to exit | A warmed STCP probe from the relay observer to the exit Agent loopback responder |
| End to end | A request through the currently effective route to the controlled exit-side responder |

The observer sends a fresh nonce and verifies the HMAC response before
reporting the relay-to-exit sample. A latency value therefore describes the
current line revision.

Timeout, unavailable, and stale describe measurement state. They do not by
themselves prove application traffic has failed. A direct test through a
controlled destination establishes transfer health. A healthy transfer can
coexist with a stale observer reading until a new sample arrives. The topology
keeps valid segment readings when another segment is unavailable.

## Run the relay observer

The observer runs on the relay ingress, close to frps. Obtain a short,
line-scoped credential file from the authenticated admin endpoint. Save it in
a private file with restrictive permissions.

    umask 077
    curl --fail-with-body \
      -H "Authorization: Bearer $ADMIN_TOKEN" \
      "https://cp.example/admin/hosts/EXIT_NAME/relay/observer" \
      > relay-observer.json
    chmod 600 relay-observer.json

Run the observer with the pinned frpc binary available on PATH, or provide its
path explicitly.

    python3 egress/relay/observe.py \
      --cp https://cp.example \
      --credentials ./relay-observer.json \
      --frpc /opt/ccproxy-exit/bin/frpc

Use --cafile followed by a control-plane CA path when the control plane uses a
private CA. Run it continuously to publish a sample about every ten seconds.
Use --once for a one-shot diagnosis. The credential JSON contains an observer
token. Remove it from the relay host when the observer is retired.

The observer fetches the active revision from its observer config endpoint,
starts a private local frpc visitor, warms the STCP connection, verifies the
signed response, and posts the result. It never needs a device token or an
exit Agent token.

## Validate and roll back

Before enabling a line for users, verify all of the following on a test exit.

1. The Agent reports ready and the console shows the current revision.
2. Direct mode reaches a controlled destination and it observes the assigned
   exit IPv4.
3. Relay mode reaches the same destination and it observes the same exit IPv4.
4. The observer reports a current relay-to-exit sample with the current revision.
5. Disable the line, confirm Relay becomes unavailable, select Direct, and
   repeat the controlled destination check.

To roll back, disable the relay line in the operator console, wait for the
Agent to stop its relay service, then select Direct on affected clients. Do not
delete the exit assignment or alter the direct entry to roll back a relay.
Rerun the exit installer only when returning to an older Agent release or
repairing the local installation.

## Review the desktop and run the acceptance lab

The following screenshots use sample identities and documentation addresses.
The desktop reads the same fields from its native connection state.
[Relayed connection](relay/relay.png) · [Direct connection](relay/direct.png) · [Narrow window and a timed-out segment](relay/narrow.png)

The isolated lab uses disposable PostgreSQL and Docker networks, a real frps,
the current Go control plane and exit Agent, and the desktop core's actual
configuration sync. Supply the two official pinned Linux release archives in
one directory. The test checks their SHA-256 values against the installer's
pins. It uses the Debian `ccx-tools` image built by the existing XTCP suite.
To enable native probe checks, stage the desktop sidecars as described in the
client build guide and add the native binary arguments below.

```sh
controlplane/test/relay/run-e2e.sh --assets "$RELAY_LINUX_ARCHIVES" \
  --native-frpc "$NATIVE_FRPC" --native-sing-box "$NATIVE_SING_BOX" --delay-check
```

The lab takes the direct interface away from the desktop, observes application
traffic at the relay, and checks the source address at an independent
destination. An 80 ms delay on each link in turn checks segment attribution.
