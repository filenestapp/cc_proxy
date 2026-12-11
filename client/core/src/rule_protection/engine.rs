//! Render the local policy and the separate exit transport.
use crate::runtime::{self, Resolver, StunPolicy, TunnelSpec};
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::{net::TcpListener, path::Path, time::Duration};

const RULES: &str = "aifree-proxy-domains";
const PROCESSES: &str = "aifree-proxy-processes";
const EXIT_DNS: &str = "aifree-use-exit-dns";
const EXIT_PORTS: &str = "aifree-exit-dns-ports";
const NO_QUIC: &str = "aifree-reject-quic";
const STUN_PROXY: &str = "aifree-proxy-stun";
const STUN_BLOCK: &str = "aifree-reject-stun";
pub(crate) const TRANSPORT: &str = "rule-transport";
const BLOCKED: &str = "rule-blocked";
pub(super) const SOCKS_USER: &str = "aifree";

pub(super) fn free_port() -> Result<u16> {
    Ok(TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port())
}

pub(crate) struct Ports {
    pub proxy: u16,
    pub api: u16,
    pub password: String,
}

impl Ports {
    pub fn new() -> Result<Self> {
        let proxy = free_port()?;
        let mut api = free_port()?;
        while api == proxy {
            api = free_port()?;
        }
        Ok(Self {
            proxy,
            api,
            password: crate::session::new_session_id(),
        })
    }

    fn socks(&self) -> Value {
        json!({"type":"socks","tag":TRANSPORT,"server":"127.0.0.1","server_port":self.proxy,
               "version":"5","username":SOCKS_USER,"password":self.password})
    }

    /// Probe the actual loopback transport. This bypasses only the local selector, never the exit.
    pub fn probe(&self) -> Value {
        json!({"log":{"disabled":true},"outbounds":[self.socks()]})
    }

    fn api_request(&self, path: &str, method: &str, body: Value) -> Result<()> {
        let client = ureq::AgentBuilder::new()
            .timeout(Duration::from_millis(500))
            .redirects(0)
            .build();
        let reply = client
            .request(method, &format!("http://127.0.0.1:{}{path}", self.api))
            .set("Authorization", &format!("Bearer {}", self.password))
            .send_json(body)?;
        ensure!(
            reply.status() == 204,
            "rule guard did not acknowledge {path}"
        );
        Ok(())
    }

    pub fn route(&self, verified: bool) -> Result<()> {
        // Close forwarding before switching an unavailable exit's DNS back to the direct resolver.
        if !verified {
            self.api_request("/proxies/egress", "PUT", json!({"name": BLOCKED}))?;
        }
        self.api_request(
            "/configs",
            "PATCH",
            json!({"mode": if verified {"Rule"} else {"Direct"}}),
        )?;
        if verified {
            self.api_request("/proxies/egress", "PUT", json!({"name": TRANSPORT}))?;
        }
        Ok(())
    }
}

fn ruleset(rules: Vec<Value>) -> Value {
    json!({"version":1,"rules":rules})
}

fn domains(spec: &TunnelSpec) -> Value {
    let mut rules = vec![];
    for (field, names) in [
        ("domain", &spec.exact_domains),
        ("domain_suffix", &spec.domains),
    ] {
        if !names.is_empty() {
            rules.push(json!({(field):names}));
        }
    }
    ruleset(rules)
}

fn processes(spec: &TunnelSpec) -> Value {
    let mut rules = vec![];
    for (field, entries) in [
        ("process_name", &spec.process_names),
        ("process_path", &spec.process_paths),
    ] {
        if !entries.is_empty() {
            rules.push(json!({(field):entries}));
        }
    }
    ruleset(rules)
}

pub(crate) fn rule_files(spec: &TunnelSpec) -> Vec<(&'static str, Value)> {
    let toggle = |enabled, rule| ruleset(if enabled { vec![rule] } else { vec![] });
    let exit_dns = spec.resolver == Resolver::Exit;
    vec![
        ("domains.json", domains(spec)),
        ("processes.json", processes(spec)),
        (
            "exit-dns.json",
            toggle(exit_dns, json!({"domain_regex":".*"})),
        ),
        (
            "exit-ports.json",
            toggle(exit_dns, json!({"network":["tcp","udp"]})),
        ),
        (
            "no-quic.json",
            toggle(spec.block_quic, json!({"network":"udp","port":443})),
        ),
        (
            "stun-proxy.json",
            toggle(
                spec.stun == Some(StunPolicy::Proxy),
                json!({"network":"udp"}),
            ),
        ),
        (
            "stun-reject.json",
            toggle(
                spec.stun == Some(StunPolicy::Reject),
                json!({"network":"udp"}),
            ),
        ),
    ]
}

pub(crate) fn policy_config(
    spec: &TunnelSpec,
    directory: &Path,
    ports: &Ports,
    bundled_frpc: Option<&Path>,
) -> Value {
    let mut cfg = runtime::render_for_host(spec, None);
    // Fake-IP mappings stay in the policy process. A fresh guard must never load an old
    // selector choice or DNS mode from disk before this connection has been verified.
    cfg["experimental"] = json!({});
    cfg["outbounds"] = json!([
        {"type":"selector","tag":"egress","outbounds":[BLOCKED,TRANSPORT],"default":BLOCKED,"interrupt_exist_connections":true},
        {"type":"block","tag":BLOCKED},
        ports.socks(),
        {"type":"direct","tag":"direct"}
    ]);
    cfg["experimental"]["clash_api"] = json!({
        "external_controller":format!("127.0.0.1:{}",ports.api),"secret":ports.password,"default_mode":"Direct"
    });
    cfg["route"]["rule_set"] = Value::Array([
        (RULES,"domains.json"), (PROCESSES,"processes.json"), (EXIT_DNS,"exit-dns.json"),
        (EXIT_PORTS,"exit-ports.json"), (NO_QUIC,"no-quic.json"),
        (STUN_PROXY,"stun-proxy.json"), (STUN_BLOCK,"stun-reject.json"),
    ].into_iter().map(|(tag,file)| json!({"type":"local","tag":tag,"format":"source","path":directory.join(file)})).collect());
    cfg["inbounds"][0]["address"] = json!([runtime::TUN_ADDRESS, runtime::TUN_IPV6_ADDRESS]);
    cfg["inbounds"][0]["dns_mode"] = "hijack".into();
    let mut rules = vec![
        json!({"action":"sniff"}),
        json!({"protocol":"dns","action":"hijack-dns"}),
    ];
    if let Some(frpc) = bundled_frpc.and_then(Path::to_str) {
        rules.push(json!({"network":"udp","protocol":"stun","ip_version":4,"process_path":[frpc],"outbound":"direct"}));
    }
    rules.push(json!({"protocol":"stun","rule_set":STUN_PROXY,"outbound":"egress"}));
    rules.push(json!({"protocol":"stun","rule_set":STUN_BLOCK,"action":"reject"}));
    rules.push(json!({"port":53,"action":"hijack-dns"}));
    rules.push(json!({"port":853,"clash_mode":"Rule","rule_set":EXIT_PORTS,"outbound":"egress"}));
    for matcher in [
        json!({"rule_set": RULES}),
        json!({"ip_cidr": [runtime::FAKEIP_RANGE]}),
        json!({"rule_set": PROCESSES, "clash_mode": "Rule"}),
    ] {
        rules.push(json!({"type":"logical","mode":"and",
                          "rules":[matcher.clone(),{"rule_set":NO_QUIC}],"action":"reject"}));
        let mut protected = matcher;
        protected["outbound"] = "egress".into();
        rules.push(protected);
    }
    cfg["route"]["rules"] = json!(rules);
    let dns = cfg["dns"]["servers"]
        .as_array_mut()
        .expect("rendered DNS servers");
    if spec.resolver == Resolver::Exit {
        dns.push(json!({"type":"local","tag":"direct-dns"}));
    } else {
        dns.push(json!({"type":"tcp","tag":"exit-dns","server":runtime::EXIT_DNS_ADDRESS,"detour":"egress"}));
    }
    let dns_rules = vec![
        json!({"rule_set":RULES,"query_type":["A"],"server":"fakeip"}),
        json!({"rule_set":RULES,"action":"predefined","rcode":"NOERROR"}),
        json!({"clash_mode":"Rule","rule_set":EXIT_DNS,"server":"exit-dns"}),
    ];
    cfg["dns"]["rules"] = json!(dns_rules);
    cfg["dns"]["final"] = "direct-dns".into();
    cfg["route"]["default_domain_resolver"] = "direct-dns".into();
    cfg
}

pub(crate) fn transport_config(spec: &TunnelSpec, ports: &Ports) -> Value {
    let mut tunnel = runtime::probe_config(spec, runtime::egress_outbound(spec));
    tunnel["inbounds"] = json!([{"type":"socks","tag":"protected-transport","listen":"127.0.0.1",
        "listen_port":ports.proxy,"users":[{"username":SOCKS_USER,"password":ports.password}]}]);
    tunnel
}
