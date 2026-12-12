//! Managed macOS peer routing. The negotiated application config carries typed
//! metadata only. Arbitrary routes and process matchers never come from the wire.
use anyhow::{ensure, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::Ipv4Addr;

const UU_SERVER: &str = "/Applications/UURemote.app/Contents/Helpers/UURemoteServer";
pub(crate) const KEY: &str = "aifree_native_peers";

#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Policy {
    addresses: Vec<Ipv4Addr>,
    prefer_uu: bool,
}

impl Policy {
    pub(crate) fn from_config(config: &Value) -> Result<Self> {
        let Some(raw) = config.get(KEY) else {
            return Ok(Self::default());
        };
        let peers: Self = serde_json::from_value(raw.clone())?;
        ensure!(peers.addresses.len() <= 8, "Too many native peers");
        let entry = config
            .pointer("/outbounds/0/server")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<Ipv4Addr>().ok());
        for (index, ip) in peers.addresses.iter().enumerate() {
            ensure!(
                crate::probe::public_ipv4(&ip.to_string()) == Some(*ip),
                "Expected a public IPv4 peer address"
            );
            ensure!(Some(*ip) != entry, "Native peer matches the tunnel entry");
            ensure!(
                !peers.addresses[..index].contains(ip),
                "Duplicate native peer"
            );
        }
        Ok(peers)
    }

    pub(crate) fn apply(&self, config: &mut Value) {
        if !self.addresses.is_empty() {
            let hosts: Vec<_> = self.addresses.iter().map(|ip| format!("{ip}/32")).collect();
            config["inbounds"][0]["route_exclude_address"] = json!(hosts);
        }
        if self.prefer_uu {
            suppress_virtual_uu_candidates(config);
        }
    }
}

// UU Remote Server probes on both the physical interface and the TUN. A STUN reply
// via the exit advertises an unusable peer candidate. Reject only the duplicate
// probe in the TUN, leaving the physical socket and its original port untouched.
// Never turn changing rendezvous servers into system-wide destination exceptions.
fn suppress_virtual_uu_candidates(config: &mut Value) {
    let tun_ip = crate::runtime::TUN_ADDRESS
        .split_once('/')
        .expect("TUN prefix")
        .0;
    let scoped = |matcher: Value| {
        json!({
            "type": "logical", "mode": "and",
            "rules": [
                {"process_path": [UU_SERVER], "source_ip_cidr": [format!("{tun_ip}/32")], "ip_version": 4},
                {"ip_cidr": [crate::runtime::FAKEIP_RANGE], "invert": true},
                matcher
            ],
            "action": "reject"
        })
    };
    let rules = config["route"]["rules"]
        .as_array_mut()
        .expect("rendered route rules");
    // Both renderers put sniff and DNS first. Keep the existing STUN policy for
    // every other process, including the separate bundled visitor exception.
    rules.insert(
        crate::runtime::STUN_RULE_INDEX,
        scoped(json!({
            "network":"udp", "protocol":"stun", "port_range":["1024:65535"]
        })),
    );
    // UU opens paired rendezvous connections on these service ports. Match
    // changing server IPs only after all protected domain and process rules.
    rules.push(scoped(
        json!({"network":["tcp","udp"], "port":[2482,2580,2581]}),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime;
    use std::path::Path;

    fn fixture() -> Value {
        serde_json::from_str(include_str!("../tests/fixtures/app-domains.json")).unwrap()
    }

    fn accepted(value: &Value) -> Result<Value> {
        let (spec, mut config) = runtime::accept(&serde_json::to_vec(value)?, Path::new("/cache"))?;
        spec.native_peers.apply(&mut config);
        Ok(config)
    }

    #[test]
    fn policy_is_opt_in_and_is_removed_before_launch() {
        let mut source = fixture();
        let baseline = accepted(&source).unwrap();
        source[KEY] = json!({"addresses":["1.2.3.4","5.6.7.8"],"prefer_uu":true});
        let mut config = accepted(&source).unwrap();
        assert!(config.get(KEY).is_none());
        assert_eq!(
            config["inbounds"][0]["route_exclude_address"],
            json!(["1.2.3.4/32", "5.6.7.8/32"])
        );
        config["inbounds"][0]
            .as_object_mut()
            .unwrap()
            .remove("route_exclude_address");
        let rules = config["route"]["rules"].as_array_mut().unwrap();
        let signaling = rules.pop().unwrap();
        let stun = rules.remove(runtime::STUN_RULE_INDEX);
        for rule in [&stun, &signaling] {
            assert_eq!(rule["action"], "reject");
            assert_eq!(rule["mode"], "and");
            assert_eq!(rule["rules"][0]["process_path"], json!([UU_SERVER]));
            assert_eq!(rule["rules"][0]["source_ip_cidr"], json!(["172.19.0.1/32"]));
            assert_eq!(
                rule["rules"][1],
                json!({"ip_cidr":[runtime::FAKEIP_RANGE],"invert":true})
            );
        }
        assert_eq!(stun["rules"][2]["protocol"], "stun");
        assert_eq!(signaling["rules"][2]["port"], json!([2482, 2580, 2581]));
        assert_eq!(config, baseline);
        source[KEY] = json!({"addresses":[],"prefer_uu":false});
        assert_eq!(accepted(&source).unwrap(), baseline);
        source[KEY] = json!({"addresses":[],"prefer_uu":true});
        assert!(accepted(&source).unwrap()["inbounds"][0]
            .get("route_exclude_address")
            .is_none());
    }

    #[test]
    fn metadata_cannot_inject_engine_fields_or_override_protected_ranges() {
        let mut source = fixture();
        for bad in [
            Value::Null,
            json!({}),
            json!({"addresses":[],"prefer_uu":"1"}),
            json!({"addresses":["1.2.3.4"],"prefer_uu":false,"process_path":["other"]}),
            json!({"addresses":["1.1.1.1","1.1.1.1"],"prefer_uu":false}),
            json!({"addresses":(1..=9).map(|i|format!("1.1.1.{i}")).collect::<Vec<_>>(),"prefer_uu":false}),
        ] {
            source[KEY] = bad;
            assert!(accepted(&source).is_err());
        }
        for ip in [
            "0.0.0.0/0",
            "0.0.0.0",
            "1.2.3.4:22",
            "127.0.0.1",
            "172.19.0.2",
            "10.0.0.1",
            "100.64.0.1",
            "169.254.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "198.19.255.255",
            "224.0.0.1",
            "::1",
            "example.com",
        ] {
            source[KEY] = json!({"addresses":[ip],"prefer_uu":false});
            assert!(accepted(&source).is_err(), "accepted {ip}");
        }
        source[KEY] = json!({"addresses":["1.1.1.1"],"prefer_uu":false});
        source["outbounds"][0]["server"] = json!("1.1.1.1");
        assert!(accepted(&source).is_err());
        source["outbounds"][0]["server"] = json!("1.2.3.4");
        assert!(accepted(&source).is_ok());
        source["inbounds"][0]["route_exclude_address"] = json!(["1.1.1.1/32"]);
        assert!(accepted(&source).is_err());
    }

    #[test]
    fn bundled_engine_accepts_managed_tunnel_without_wire_metadata() {
        let Some(binary) = std::env::var_os("AIFREE_TEST_SING_BOX") else {
            return;
        };
        let config = if let Some(path) = std::env::var_os("AIFREE_TEST_MANAGED_APP") {
            let response: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            assert_eq!(
                response[KEY],
                json!({"addresses":["1.1.1.1"],"prefer_uu":true})
            );
            response
        } else {
            let mut local = fixture();
            local[KEY] = json!({"addresses":["1.1.1.1"],"prefer_uu":true});
            local
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let engine = accepted(&config).unwrap();
        assert_eq!(
            engine["inbounds"][0]["route_exclude_address"],
            json!(["1.1.1.1/32"])
        );
        assert!(engine.get(KEY).is_none());
        assert!(engine["route"]["rules"].to_string().contains(UU_SERVER));
        std::fs::write(&path, serde_json::to_vec(&engine).unwrap()).unwrap();
        let check = std::process::Command::new(binary)
            .args(["check", "-c"])
            .arg(path)
            .output()
            .unwrap();
        assert!(
            check.status.success(),
            "{}",
            String::from_utf8_lossy(&check.stderr)
        );
    }
}
