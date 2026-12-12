//! Local macOS peer settings. Exact host routes belong to the TUN. UU selects its
//! own native socket when its duplicate virtual-interface candidates are unavailable.
use crate::session::{self, Paths};
use crate::{commands, fsguard, supervisor::Status};
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::io;
use std::net::Ipv4Addr;
use std::path::Path;

const FILE_NAME: &str = "native-peers";
const MAX_PEERS: usize = 8;
const MAX_BYTES: usize = 512;
const UU_FILE: &str = "prefer-uu-native";
const UU_SERVER: &str = "/Applications/UURemote.app/Contents/Helpers/UURemoteServer";

pub(crate) fn parse(input: &str) -> Result<Vec<Ipv4Addr>> {
    ensure!(input.len() <= MAX_BYTES, "Native peer list is too long");
    let mut peers = Vec::new();
    for word in input.split_whitespace() {
        let address = crate::probe::public_ipv4(word)
            .ok_or_else(|| anyhow::anyhow!("Expected a public IPv4 peer address"))?;
        if !peers.contains(&address) {
            ensure!(peers.len() < MAX_PEERS, "Too many native peers");
            peers.push(address);
        }
    }
    Ok(peers)
}

pub fn load(directory: &Path) -> Result<Vec<Ipv4Addr>> {
    let file = directory.join(FILE_NAME);
    match std::fs::symlink_metadata(&file) {
        Ok(info) => ensure!(info.is_file(), "Invalid native peer file"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    }
    let content = fsguard::read_regular_file(&file, MAX_BYTES as u64)?;
    parse(std::str::from_utf8(&content)?)
}

#[derive(Debug, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SaveError {
    Invalid,
    ExitConflict,
    Busy,
    WriteFailed,
}

pub fn save(
    paths: &Paths,
    input: &str,
    exit: Option<Ipv4Addr>,
) -> Result<Vec<Ipv4Addr>, SaveError> {
    let peers = parse(input).map_err(|_| SaveError::Invalid)?;
    if exit.is_some_and(|ip| peers.contains(&ip)) {
        return Err(SaveError::ExitConflict);
    }
    let text = peers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    save_local(paths, FILE_NAME, text.as_bytes())?;
    Ok(peers)
}

pub fn uu_enabled(directory: &Path) -> Result<bool> {
    let file = directory.join(UU_FILE);
    match std::fs::symlink_metadata(&file) {
        Ok(info) => ensure!(info.is_file(), "Invalid UU preference file"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    }
    match fsguard::read_regular_file(&file, 1)?.as_slice() {
        b"1" => Ok(true),
        b"0" => Ok(false),
        _ => anyhow::bail!("Invalid UU preference"),
    }
}

pub fn save_uu(paths: &Paths, enabled: bool) -> Result<bool, SaveError> {
    save_local(paths, UU_FILE, if enabled { b"1" } else { b"0" })?;
    Ok(enabled)
}

fn save_local(paths: &Paths, name: &str, data: &[u8]) -> Result<(), SaveError> {
    let _connection = commands::try_connection_lock(paths)
        .map_err(|_| SaveError::WriteFailed)?
        .ok_or(SaveError::Busy)?;
    let _session = session::lock(paths).map_err(|_| SaveError::WriteFailed)?;
    if Status::guarded(paths).is_some()
        || Status::for_paths(paths).is_some_and(|status| status.is_active())
    {
        return Err(SaveError::Busy);
    }
    session::write_atomic(&paths.dir.join(name), data, true).map_err(|_| SaveError::WriteFailed)
}

pub(crate) fn apply(config: &mut Value, peers: &[Ipv4Addr], prefer_uu: bool) {
    if !peers.is_empty() {
        let hosts: Vec<_> = peers.iter().map(|ip| format!("{ip}/32")).collect();
        config["inbounds"][0]["route_exclude_address"] = json!(hosts);
    }
    if prefer_uu {
        suppress_virtual_uu_candidates(config);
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

    #[test]
    fn accepts_only_a_bounded_set_of_public_host_routes() {
        for address in [
            "0.0.0.0/0",
            "1.2.3.4/24",
            "1.2.3.4:443",
            "example.org",
            "::1",
            "127.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "169.254.1.1",
            "172.19.0.2",
            "192.0.2.53",
            "192.0.2.254",
            "192.168.0.1",
            "198.18.0.1",
            "198.19.255.255",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert!(parse(address).is_err(), "accepted {address}");
        }
        let too_many: String = (1..=9).map(|n| format!("1.2.3.{n}\n")).collect();
        assert!(parse(&too_many).is_err());
    }

    #[test]
    fn native_peers_are_local_and_only_change_tun_routes() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(Some(dir.path().to_owned())).unwrap();
        assert!(load(&paths.dir).unwrap().is_empty());
        save(&paths, "1.2.3.4\n5.6.7.8\n1.2.3.4", None).unwrap();
        let peers = load(&paths.dir).unwrap();
        assert!(save(&paths, "198.18.1.1", None).is_err());
        assert_eq!(
            save(&paths, "5.6.7.8", Some("5.6.7.8".parse().unwrap())),
            Err(SaveError::ExitConflict)
        );
        assert_eq!(load(&paths.dir).unwrap(), peers);
        let mut original: Value =
            serde_json::from_str(include_str!("../tests/fixtures/app-domains.json")).unwrap();
        let mut config = original.clone();
        apply(&mut config, &peers, false);
        assert_eq!(
            config["inbounds"][0]["route_exclude_address"],
            json!(["1.2.3.4/32", "5.6.7.8/32"])
        );
        assert!(
            crate::runtime::accept(&serde_json::to_vec(&config).unwrap(), Path::new("/cache"))
                .is_err()
        );
        config["inbounds"][0]
            .as_object_mut()
            .unwrap()
            .remove("route_exclude_address");
        assert_eq!(config, original);
        let lock = commands::try_connection_lock(&paths).unwrap().unwrap();
        assert!(save(&paths, "", None).is_err());
        drop(lock);
        save(&paths, "", None).unwrap();
        apply(&mut original, &load(&paths.dir).unwrap(), false);
        assert_eq!(config, original);
    }

    #[test]
    fn uu_preference_is_opt_in_private_and_separate_from_static_peers() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(Some(dir.path().to_owned())).unwrap();
        assert!(!uu_enabled(&paths.dir).unwrap());
        let original = save(&paths, "1.2.3.4", None).unwrap();
        save_uu(&paths, true).unwrap();
        let file = paths.dir.join(UU_FILE);
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o077,
            0
        );
        assert!(uu_enabled(&paths.dir).unwrap());
        let lock = commands::try_connection_lock(&paths).unwrap().unwrap();
        assert_eq!(save_uu(&paths, false), Err(SaveError::Busy));
        drop(lock);
        assert!(uu_enabled(&paths.dir).unwrap());
        save_uu(&paths, false).unwrap();
        assert!(!uu_enabled(&paths.dir).unwrap());
        std::fs::write(&file, b"1\n").unwrap();
        assert!(uu_enabled(&paths.dir).is_err());
        std::fs::remove_file(&file).unwrap();
        symlink(paths.dir.join(FILE_NAME), &file).unwrap();
        assert!(uu_enabled(&paths.dir).is_err());
        assert_eq!(load(&paths.dir).unwrap(), original);
    }

    #[test]
    fn bundled_engine_accepts_uu_rules_in_the_normal_tunnel() {
        let Some(binary) = std::env::var_os("AIFREE_TEST_SING_BOX") else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let (_, mut config) = crate::runtime::accept(
            include_bytes!("../tests/fixtures/app-domains.json"),
            &dir.path().join("cache.db"),
        )
        .unwrap();
        apply(&mut config, &[], true);
        let path = dir.path().join("config.json");
        std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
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

    #[test]
    fn dynamic_uu_filter_does_not_create_routes_or_weaken_other_application_rules() {
        let original: Value =
            serde_json::from_str(include_str!("../tests/fixtures/app-domains.json")).unwrap();
        let mut cfg = original.clone();
        apply(&mut cfg, &[], true);
        assert!(
            crate::runtime::accept(&serde_json::to_vec(&cfg).unwrap(), Path::new("/cache"))
                .is_err()
        );
        let rules = cfg["route"]["rules"].as_array_mut().unwrap();
        let signaling = rules.pop().unwrap();
        let stun = rules.remove(crate::runtime::STUN_RULE_INDEX);
        for rule in [&stun, &signaling] {
            assert_eq!(rule["action"], "reject");
            assert_eq!(rule["mode"], "and");
            assert_eq!(rule["rules"][0]["source_ip_cidr"], json!(["172.19.0.1/32"]));
            assert_eq!(rule["rules"][0]["process_path"], json!([UU_SERVER]));
            assert_eq!(
                rule["rules"][1],
                json!({"ip_cidr":[crate::runtime::FAKEIP_RANGE],"invert":true})
            );
        }
        assert_eq!(stun["rules"][2]["protocol"], "stun");
        assert_eq!(stun["rules"][2]["network"], "udp");
        assert_eq!(signaling["rules"][2]["port"], json!([2482, 2580, 2581]));
        assert_eq!(original, cfg);
    }
}
