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

## Install a managed relay on Linux or macOS

Publish a control plane and Agent install distribution from the same source revision.
The assigned exit needs a relay-capable Agent and its relay frpc service. An exit
already using STCP, such as one running the 208 pilot Agent, is ready for this flow.

1. Open the assigned exit in the operator console and select **Install relay Agent**.
   Enter a name, the relay's public DNS name or IPv4, and its TCP port. Set the
   region to `HK` for a Hong Kong relay. The default port is `7003`.
2. Allow inbound TCP on that port in the relay's network and host firewalls.
   The relay needs outbound HTTPS to the control plane and the pinned FRP
   archive on downloads.aifree.sg. The installer also supports the upstream
   archive as a fallback.
   Clients and the assigned exit both connect to the relay's public TCP port.
3. Run the generated command on a Linux amd64 or arm64 relay with systemd,
   or on a Mac with an Intel or Apple silicon processor and an administrator account.
   Paste the installation code at the prompt. The 30-minute code binds the
   first node that claims it. The command contains the installation ID.
4. Refresh the exit page to see the Agent come online. An exit without a
   relay attaches it automatically. For an exit with a configured relay,
   use **Activate** when ready to switch that exit to the prepared relay.

The installer verifies the Go Agent binary and the pinned frp archive, then
starts `ccproxy-relay.service` on Linux or the `com.ccproxy.relay` LaunchDaemon
on macOS. The Agent creates a local CA and a renewable
TLS certificate for the relay's public address, starts frps, and registers the
public CA with the control plane. The exit Agent fetches its STCP mappings on
its next sync. The relay Agent starts its own measurement visitor and reports
the backhaul RTT. The line becomes ready for clients after the exit Agent
confirms its mappings and the relay Agent verifies the first backhaul response.

For non-interactive installation, pass a private `--token-file` to the downloaded
installer. These commands show the service state and logs on the relay server.

```sh
systemctl status ccproxy-relay.service
journalctl -u ccproxy-relay.service -f
```

On macOS, use `sudo launchctl print system/com.ccproxy.relay` for the service
state and `sudo tail -f /var/db/ccproxy-relay/agent.log` for logs.

The console can revoke one installation. Revocation disables its active line
and invalidates that node's credential. This release assigns one active relay
per exit. A prepared line can come online alongside a configured line.

Use **Edit** on a standby relay card to update its name and region. Before the
Agent claims the installation, you can also edit the public address and port.
**Manage relay** opens that relay's row in the exit detail. Its row can issue a
new installation command for an unclaimed node or activate an online standby.

## Edit an ordered route in the topology

Use **Add egress host** beside the control plane to register an exit and open
its Agent installation instructions. For an exit with a managed relay, use the
plus button before the first hop or on any link to insert a relay in that
position. Select an online Agent registered for the same exit. The installation
option registers a new relay for that exit. After it comes online, select it at
the same position. The minus button removes a hop from a multi-hop route.

Each relay before the last hop needs an Agent with forwarding and link probes.
It forwards TCP to the certificate-verified address of the next relay. The
terminal relay supplies the STCP connection to the exit. Changing the terminal
relay also changes the single-hop relay assigned to the exit.

The desktop offers the ordered route after every relay reports a fresh link
check and the terminal relay is ready. The ordered route and the single-hop
route each have a distinct identity in the route selector.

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
| Region | Optional ISO country or territory code, or an exact region name for the relay pin |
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

| Desktop reading | Measurement |
| --- | --- |
| Device to relay | A warmed Yamux ping to the first relay over an authenticated TLS connection. |
| Relay to next relay | A warmed Yamux ping sent by each forwarding Agent to the next relay. The next hop answers using its own TLS certificate. |
| Relay to exit | An authenticated challenge from the terminal relay observer over STCP to the exit Agent. |
| Exit round trip | A warmed DNS exchange answered by the assigned exit over the selected transport. This requires a control plane and exit configuration that support the responder. |
| HTTPS via exit | A warmed HTTP/1.1 request to `https://aifree.sg/robots.txt` sent through the active, fingerprint-verified egress. This includes the network beyond the exit. |

The segment readings and the exit round trip come from independent probes.
For the exit round trip and HTTPS readings, the helper can spend up to twelve
seconds starting and warming the connection. The timed request has a separate
five-second deadline.
On Windows the endpoint probes use a temporary loopback listener that forwards
only to the measurement destination over the active, fingerprint-verified egress.

An older control plane answers the responder enrollment request with HTTP 404.
The desktop then measures HTTPS via the selected exit. It also uses this
measurement while a newly enrolled exit is still applying its configuration.
The footer identifies the method. Only the exit-local measurement can supply
a numeric direct-link label on the map. Either method can time out during an
actual connectivity problem. The public exit IP is verified independently.

The map places the device and exit at representative country or territory
coordinates. The desktop obtains the device's network region using a direct
HTTPS request to `aifree.sg/cdn-cgi/trace`. The desktop runs a separate trace
through the active exit. Both paths can retry at `app.aifree.sg/cdn-cgi/trace`
within the existing timeout. An IP-only response can reuse the last region
for the same IP and route for up to seven minutes from the original reading.
The desktop hides the exit region whenever it cannot verify the address.
For a relay,
an exact operator-provided region name or ISO country code supplies the
location. An unknown location stays in the ordered route without a map pin.
Multiple roles in the same region share a pin. Network regions can reflect
an upstream VPN and have country-level accuracy. The bundled coastline and
label points use the same projection and work without a map tile service.
[Cloudflare trace endpoint](https://developers.cloudflare.com/fundamentals/reference/cdn-cgi-endpoint/) · [Natural Earth public-domain map data](https://www.naturalearthdata.com/about/terms-of-use/)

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

The lab has two modes, each with its own invocation.

The default public Direct/Relay regression. The native timing arguments are
optional and apply only to this mode:

```sh
controlplane/test/relay/run-e2e.sh --assets "$RELAY_LINUX_ARCHIVES" \
  --native-frpc "$NATIVE_FRPC" --native-sing-box "$NATIVE_SING_BOX" --delay-check
```

The lab takes the direct interface away from the desktop, observes application
traffic at the relay, and checks the source address at an independent
destination. An 80 ms delay on each link in turn checks segment attribution.

The NATed exit, run with `--nat`:

```sh
controlplane/test/relay/run-e2e.sh --assets "$RELAY_LINUX_ARCHIVES" --nat \
  --evidence "$EVIDENCE_DIR/relay-nat-acceptance.json"
```

Each NAT run creates four networks with a random `ccrelay-` prefix and removes
them afterwards:

| Network | Members |
| --- | --- |
| `client` | The desktop and the relay's client side |
| `public` | The relay, the control plane, the destination and the test NAT gateway |
| `home` | Only the exit and the gateway. Docker masquerade is disabled on this bridge, and the exit's default route points at the gateway |
| `db` | PostgreSQL |

The gateway masquerades the home network. It counts the exit's outbound
control-plane and relay flows, and any connection forwarded into the home
network. Inbound forwarding stays closed for the whole run. The gateway image is
built from `--image` with iptables and removed afterwards. To use an existing
image instead, pass `--nat-image`.

The NAT run checks the following, in order:

1. The Agent registers outbound through the gateway, and the relay sees the
   gateway's address. This is recorded as registration only.
2. With the user port listening, neither the desktop nor a public peer can
   dial the exit or the gateway's user port.
3. A relayed application request reaches the destination, which observes the
   gateway's public IPv4 in its response and in its own log. The payload is
   visible on the relay's interfaces and on the gateway's exit-to-relay
   counter, and no inbound connection is used.
4. Stopping the relay breaks forwarding. After a restart, a new application
   request must succeed before registration is checked again.
5. A line change reaches the Agent, device discovery and the observer.
6. A second user on the same exit receives only their own mapping. Their STCP
   secret cannot reach the first user's mapping.
7. A revoked device is refused by the exit while the relay stays registered.
8. The second user's own visitor and credentials, on that user's own loopback
   bind port, reach the gateway's IPv4 while the first user's also do.
   Releasing the second user raises the line revision. The Agent confirms it,
   and the mapping disappears from the exit's relay configuration and from
   the relay frpc's live status. The second user's still-running visitor then
   fails, and the first user's request still succeeds.
9. Disabling the line stops the exit's relay frpc and removes its
   configuration. Device discovery then offers no relay route, relayed
   requests stop, and the exit's heartbeat keeps being accepted.

`--evidence` writes role names, lab addresses and check results with every lab
credential redacted. The file is written even after a failure, and lab
resources are removed afterwards in either case.
