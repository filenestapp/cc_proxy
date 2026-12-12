//! Local, exact IPv4 exceptions to the macOS TUN's automatic routes.
//! The TUN owns these exclusions, including cleanup on termination and interface changes.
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
    let _connection = commands::try_connection_lock(paths)
        .map_err(|_| SaveError::WriteFailed)?
        .ok_or(SaveError::Busy)?;
    let _session = session::lock(paths).map_err(|_| SaveError::WriteFailed)?;
    if Status::guarded(paths).is_some()
        || Status::for_paths(paths).is_some_and(|status| status.is_active())
    {
        return Err(SaveError::Busy);
    }
    let text = peers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    session::write_atomic(&paths.dir.join(FILE_NAME), text.as_bytes(), true)
        .map_err(|_| SaveError::WriteFailed)?;
    Ok(peers)
}

pub(crate) fn apply(config: &mut Value, peers: &[Ipv4Addr]) {
    if !peers.is_empty() {
        let hosts: Vec<_> = peers.iter().map(|ip| format!("{ip}/32")).collect();
        config["inbounds"][0]["route_exclude_address"] = json!(hosts);
    }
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
        apply(&mut config, &peers);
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
        apply(&mut original, &load(&paths.dir).unwrap());
        assert_eq!(config, original);
    }
}
