//! Keep the local sing-box config in step with the control plane.

use crate::api::{Api, ConfigFetch};
use crate::session::{self, read_etag, write_atomic, Paths, Session};
use crate::visitor::{self, VisitorSync};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutePreference {
    Direct,
    Relay,
    RelayChain,
}
impl RoutePreference {
    pub fn uses_relay(self) -> bool {
        matches!(self, Self::Relay | Self::RelayChain)
    }
}
impl Default for RoutePreference {
    fn default() -> Self {
        Self::Direct
    }
}
#[derive(Serialize, Deserialize)]
struct StoredRoutePreference {
    server: String,
    user: String,
    device: String,
    preference: RoutePreference,
    #[serde(default)]
    relay_id: u64,
    #[serde(default)]
    explicit: bool,
}

fn stored_route(paths: &Paths, session: &Session) -> Option<StoredRoutePreference> {
    let data = fs::read(paths.route_preference(session)).ok()?;
    let stored: StoredRoutePreference = serde_json::from_slice(&data).ok()?;
    (stored.server == session.server && stored.user == session.user && stored.device == session.device)
        .then_some(stored)
}

pub fn route_preference(paths: &Paths, session: &Session) -> RoutePreference {
    stored_route(paths, session).map(|route| route.preference).unwrap_or_default()
}

pub fn route_selection(paths: &Paths, session: &Session) -> (RoutePreference, Option<u64>) {
    stored_route(paths, session).map(|route| {
        let id = (route.preference.uses_relay() && route.relay_id != 0).then_some(route.relay_id);
        (route.preference, id)
    }).unwrap_or_default()
}

pub fn pinned_relay_id(paths: &Paths, session: &Session) -> Option<u64> {
    stored_route(paths, session).filter(|route| route.preference.uses_relay() && route.relay_id != 0)
        .map(|route| route.relay_id)
}

pub(crate) fn explicit_relay_id(paths: &Paths, session: &Session) -> Option<u64> {
    stored_route(paths, session).filter(|route| route.explicit && route.preference.uses_relay() && route.relay_id != 0)
        .map(|route| route.relay_id)
}

pub fn set_route_preference(paths: &Paths, session: &Session, preference: RoutePreference) -> Result<()> {
    select_route(paths, session, preference, None)
}

pub fn select_route(paths: &Paths, session: &Session, preference: RoutePreference, route_id: Option<u64>) -> Result<()> {
    anyhow::ensure!(route_id.is_none_or(|id| id > 0 && preference.uses_relay()), "invalid relay route selection");
    let _route = session::route_lock(paths)?;
    let _g = session::lock(paths)?;
    anyhow::ensure!(Session::is_current(paths, &session.id), "the signed-in session changed");
    for path in [paths.etag(), paths.visitor_etag()] {
        if let Err(error) = fs::remove_file(path) {
            if error.kind() != std::io::ErrorKind::NotFound {
                return Err(error.into());
            }
        }
    }
    let previous = stored_route(paths, session);
    write_atomic(
        &paths.route_preference(session),
        &serde_json::to_vec(&StoredRoutePreference {
            server: session.server.clone(),
            user: session.user.clone(),
            device: session.device.clone(),
            preference,
            relay_id: route_id.unwrap_or(0),
            explicit: route_id.is_some(),
        })?,
        true,
    )?;
    if previous.is_none_or(|route| route.preference != preference || route.relay_id != route_id.unwrap_or(0)) {
        visitor::remove_config_files(paths);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq)]
pub enum SyncOutcome {
    /// A new config was written; a running supervisor picks it up on its own.
    Updated,
    Unchanged,
    /// The token is no longer valid; the session and config were removed and the tunnel must stop.
    SignedOut,
    /// No exit is assigned; the config was removed and the tunnel must stop. Carries the server's message.
    Unassigned(String),
    /// The session this poll was made for was signed out or replaced meanwhile; the reply was dropped.
    Superseded,
    /// The exit host uses XTCP, but this device cannot get a working visitor: carries the reason. The visitor files
    /// were removed (or never written); the tunnel must stop, since sing-box dials the visitor.
    XtcpUnavailable(String),
    RelayUnavailable(String),
}

/// One poll. `mode` is the sing-box client mode to request (see [`crate::DEFAULT_MODE`]).
///
/// The request runs without any lock; its result is applied only if `session` is still the stored session, checked
/// and applied under [`session::lock`] (review finding CC-07).
pub fn sync_once(paths: &Paths, session: &Session, mode: &str) -> Result<SyncOutcome> {
    sync_once_with(paths, session, mode, false, |body| Ok(body.to_vec()))
}
fn sync_once_with(paths: &Paths, session: &Session, mode: &str, relayed: bool, transform: impl FnOnce(&[u8]) -> Result<Vec<u8>>) -> Result<SyncOutcome> {
    let api = Api::new(&session.server)?;
    // Refresh an unreadable or missing config, including a copy left by the legacy privileged client.
    let readable_config = crate::fsguard::open_no_follow(&paths.config())
        .is_ok_and(|file| file.metadata().is_ok_and(|metadata| metadata.is_file()));
    let etag = if readable_config { read_etag(paths) } else { None };
    let remote_etag = etag.as_deref().and_then(|tag| {
        if relayed { tag.strip_prefix("relay:") } else { (!tag.starts_with("relay:")).then_some(tag) }
    });
    let exit_dns = paths.exit_dns()?;
    let reply = api.config(&session.token, mode, remote_etag, exit_dns)?;
    let _g = session::lock(paths)?;
    if !Session::is_current(paths, &session.id) || exit_dns != paths.exit_dns()? {
        return Ok(SyncOutcome::Superseded);
    }
    if mode == "app" && exit_dns {
        let cached;
        let body = match &reply {
            ConfigFetch::Changed { body, .. } => Some(body.as_slice()),
            ConfigFetch::NotModified if remote_etag.is_some() => {
                cached = crate::runtime::read_client_config(&paths.config())?;
                Some(cached.as_slice())
            }
            _ => None,
        };
        if let Some(body) = body {
            let config = serde_json::from_slice(body)?;
            anyhow::ensure!(crate::runtime::extract(&config)?.resolver == crate::runtime::Resolver::Exit,
                "the control plane did not provide exit DNS; update it before connecting");
        }
    }
    match reply {
        ConfigFetch::NotModified if remote_etag.is_some() => Ok(SyncOutcome::Unchanged),
        ConfigFetch::NotModified => bail!("control plane returned 304 without a matching route configuration"),
        ConfigFetch::Changed { etag, body } => {
            write_atomic(&paths.config(), &transform(&body)?, true)?;
            let tag = if relayed { format!("relay:{etag}") } else { etag };
            write_atomic(&paths.etag(), tag.as_bytes(), false)?;
            Ok(SyncOutcome::Updated)
        }
        ConfigFetch::Unauthorized => {
            Session::clear_locked(paths);
            Ok(SyncOutcome::SignedOut)
        }
        ConfigFetch::Unassigned(msg) => {
            let _ = fs::remove_file(paths.config());
            let _ = fs::remove_file(paths.etag());
            visitor::remove_config_files(paths);
            Ok(SyncOutcome::Unassigned(msg))
        }
    }
}

fn relay_config(body: &[u8], bind_port: u16) -> Result<Vec<u8>> {
    let mut config: serde_json::Value = serde_json::from_slice(body).context("config is not JSON")?;
    let outbound = config
        .pointer_mut("/outbounds/0")
        .and_then(|value| value.as_object_mut())
        .ok_or_else(|| anyhow::anyhow!("config has no egress outbound"))?;
    if outbound.get("tag").and_then(|value| value.as_str()) != Some("egress") {
        bail!("config's first outbound is not egress");
    }
    outbound.insert("server".into(), serde_json::Value::String(visitor::BIND_ADDR.into()));
    outbound.insert("server_port".into(), serde_json::Value::Number(bind_port.into()));
    Ok(serde_json::to_vec(&config)?)
}
fn rewrite_relay_config(paths: &Paths) -> Result<bool> {
    let info = visitor::read_info(paths)
        .ok_or_else(|| anyhow::anyhow!("the selected relay has no visitor configuration"))?;
    let original = fs::read(paths.config()).context("reading the tunnel config")?;
    let rewritten = relay_config(&original, info.bind_port)?;
    if original != rewritten {
        write_atomic(&paths.config(), &rewritten, true)?;
        return Ok(true);
    }
    Ok(false)
}

fn gate_relay_config(paths: &Paths) -> Result<()> {
    let original = match fs::read(paths.config()) {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("reading the tunnel config"),
    };
    let config: serde_json::Value = serde_json::from_slice(&original).context("config is not JSON")?;
    let port = config
        .pointer("/outbounds/0/server_port")
        .and_then(|value| value.as_u64())
        .ok_or_else(|| anyhow::anyhow!("config has no egress port"))?;
    let rewritten = relay_config(&original, u16::try_from(port).context("config egress port is invalid")?)?;
    if rewritten != original {
        write_atomic(&paths.config(), &rewritten, true)?;
    }
    Ok(())
}

// Called under the session lock, before a visitor for a different line can reach disk.
pub(crate) fn pin_relay_identity_locked(paths: &Paths, session: &Session, route_id: u64, chained: bool) -> Result<bool> {
    let Ok(data) = fs::read(paths.route_preference(session)) else {
        return Ok(false);
    };
    let mut stored: StoredRoutePreference =
        serde_json::from_slice(&data).context("reading the route preference")?;
    let expected = if chained { RoutePreference::RelayChain } else { RoutePreference::Relay };
    if stored.server != session.server
        || stored.user != session.user
        || stored.device != session.device
        || stored.preference != expected
    {
        return Ok(false);
    }
    if stored.relay_id != 0 && stored.relay_id != route_id {
        return Ok(false);
    }
    if stored.relay_id == 0 {
        stored.relay_id = route_id;
        write_atomic(&paths.route_preference(session), &serde_json::to_vec(&stored)?, true)?;
    }
    Ok(true)
}

/// Poll the tunnel config and XTCP visitor for the CLI and desktop app. The visitor and its tunnel entry must agree.
pub fn sync_with_visitor(paths: &Paths, session: &Session, mode: &str) -> Result<SyncOutcome> {
    let config = sync_once(paths, session, mode)?;
    if !matches!(config, SyncOutcome::Updated | SyncOutcome::Unchanged) {
        return Ok(config);
    }
    let changed = match visitor::sync_visitor(paths, session)? {
        VisitorSync::SignedOut => return Ok(SyncOutcome::SignedOut),
        VisitorSync::Superseded => return Ok(SyncOutcome::Superseded),
        VisitorSync::Unavailable(msg) => return Ok(SyncOutcome::XtcpUnavailable(msg)),
        VisitorSync::Updated => true,
        // An older control plane without the endpoint: connect exactly as before this feature.
        VisitorSync::NotNeeded | VisitorSync::Unchanged | VisitorSync::Unsupported => false,
    };
    let _g = session::lock(paths)?;
    if !Session::is_current(paths, &session.id) {
        return Ok(SyncOutcome::Superseded);
    }
    if let Err(e) = visitor::check_entry(paths) {
        visitor::remove_config_files(paths);
        return Ok(SyncOutcome::XtcpUnavailable(format!("{e:#}")));
    }
    Ok(if changed { SyncOutcome::Updated } else { config })
}

pub fn sync_with_relay(paths: &Paths, session: &Session, mode: &str) -> Result<SyncOutcome> {
    // Close the public-entry route before asking for relay credentials. A 204, 409, or timeout must never leave a
    // selected Relay connection pointing at its old public egress.
    {
        let _g = session::lock(paths)?;
        if !Session::is_current(paths, &session.id) {
            return Ok(SyncOutcome::Superseded);
        }
        gate_relay_config(paths)?;
    }
    let relay = match visitor::sync_relay(paths, session)? {
        VisitorSync::SignedOut => return Ok(SyncOutcome::SignedOut),
        VisitorSync::Superseded => return Ok(SyncOutcome::Superseded),
        VisitorSync::Unavailable(message) => return Ok(SyncOutcome::RelayUnavailable(message)),
        VisitorSync::Updated => true,
        VisitorSync::Unchanged => false,
        VisitorSync::NotNeeded | VisitorSync::Unsupported => {
            unreachable!("relay sync never returns direct outcomes")
        }
    };
    let bind_port = visitor::read_info(paths)
        .map(|info| info.bind_port)
        .ok_or_else(|| anyhow::anyhow!("the selected relay has no visitor configuration"))?;
    let config = sync_once_with(paths, session, mode, true, |body| relay_config(body, bind_port))?;
    if !matches!(config, SyncOutcome::Updated | SyncOutcome::Unchanged) {
        return Ok(config);
    }
    let _g = session::lock(paths)?;
    if !Session::is_current(paths, &session.id) {
        return Ok(SyncOutcome::Superseded);
    }
    let rewritten = rewrite_relay_config(paths)?;
    if let Err(error) = visitor::check_entry(paths) {
        visitor::remove_config_files(paths);
        return Ok(SyncOutcome::RelayUnavailable(format!("{error:#}")));
    }
    Ok(if relay || rewritten || matches!(config, SyncOutcome::Updated) {
        SyncOutcome::Updated
    } else {
        SyncOutcome::Unchanged
    })
}
pub fn sync_with_route(paths: &Paths, session: &Session, mode: &str) -> Result<SyncOutcome> {
    let _route = session::route_lock(paths)?;
    match route_preference(paths, session) {
        RoutePreference::Direct => sync_with_visitor(paths, session, mode),
        RoutePreference::Relay | RoutePreference::RelayChain => sync_with_relay(paths, session, mode),
    }
}

/// Fetch one real route into a fresh scratch directory for an unprivileged
/// measurement. Its visitor binds a different loopback port from the live app.
pub fn prepare_route_probe(
    paths: &Paths,
    session: &Session,
    preference: RoutePreference,
    route_id: Option<u64>,
    port: u16,
) -> Result<()> {
    anyhow::ensure!(port != 0 && !paths.session().exists() && !paths.config().exists(), "a route probe requires fresh state");
    session.save(paths)?;
    select_route(paths, session, preference, route_id)?;
    let outcome = sync_with_route(paths, session, crate::DEFAULT_MODE)?;
    anyhow::ensure!(matches!(outcome, SyncOutcome::Updated | SyncOutcome::Unchanged), "the selected route could not be synchronized");
    let config = fs::read(paths.config())?;
    if let Some(mut info) = visitor::read_info(paths) {
        visitor::check_entry(paths)?;
        let toml = fs::read_to_string(paths.visitor_toml())?;
        let original = format!("bindPort = {}\n", info.bind_port);
        anyhow::ensure!(toml.split_inclusive('\n').filter(|line| *line == original).count() == 1, "the visitor has no matching bind port");
        let toml = toml.replacen(&original, &format!("bindPort = {port}\n"), 1);
        info.bind_port = port;
        write_atomic(&paths.visitor_toml(), toml.as_bytes(), true)?;
        write_atomic(&paths.visitor_info(), &serde_json::to_vec(&info)?, true)?;
        write_atomic(&paths.config(), &relay_config(&config, port)?, true)?;
        visitor::check_entry(paths)?;
    } else {
        let outbound: serde_json::Value = serde_json::from_slice(&config)?;
        let server = outbound.pointer("/outbounds/0/server").and_then(|value| value.as_str()).unwrap_or_default();
        let loopback = server.eq_ignore_ascii_case("localhost") ||
            server.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
        anyhow::ensure!(!loopback && !preference.uses_relay(), "the selected route requires its own visitor");
    }
    Ok(())
}
