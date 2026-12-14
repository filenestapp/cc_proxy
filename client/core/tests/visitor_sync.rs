//! Issue #61: the desktop app keeps the XTCP visitor files in step with `GET /v1/xtcp-visitor`, next to the sing-box
//! config: written privately, replaced on rotation, removed for a public-entry host, a 409, a 401 and sign-out.

use ccproxy_core::session::{Paths, Session};
use ccproxy_core::sync::{prepare_route_probe, select_route, set_route_preference, sync_with_relay, sync_with_route, sync_with_visitor, RoutePreference, SyncOutcome};
use ccproxy_core::visitor::{self, sync_visitor, VisitorSync};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

const CA: &str = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIBATAKBggqhkjOPQQDAjAX\n-----END CERTIFICATE-----\n";

type Routes = Arc<Mutex<Vec<(String, String)>>>;

/// A tiny HTTP server: answers each request with the response registered for its path, and records the requests
/// (path and If-None-Match) it saw.
struct Server {
    url: String,
    routes: Arc<Mutex<std::collections::HashMap<String, String>>>,
    seen: Routes,
}

fn server() -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let routes: Arc<Mutex<std::collections::HashMap<String, String>>> = Arc::default();
    let seen: Routes = Arc::default();
    let (r, s) = (routes.clone(), seen.clone());
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let mut reader = BufReader::new(conn.try_clone().unwrap());
            let mut first = String::new();
            reader.read_line(&mut first).unwrap();
            let path = first.split_whitespace().nth(1).unwrap_or("").to_string();
            let mut etag = String::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("if-none-match:") {
                    etag = v.trim().to_string();
                }
            }
            s.lock().unwrap().push((path.clone(), etag));
            let routes = r.lock().unwrap();
            let base = path.split_once('?').map_or(path.as_str(), |(base, _)| base);
            let resp = routes.get(&path).or_else(|| routes.get(base)).cloned().unwrap_or_else(|| status(404, ""));
            let _ = conn.write_all(resp.as_bytes());
        }
    });
    Server { url, routes, seen }
}

impl Server {
    fn route(&self, path: &str, response: String) {
        self.routes.lock().unwrap().insert(path.into(), response);
    }
}

fn status(code: u16, body: &str) -> String {
    format!("HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len())
}

fn ok(etag: &str, body: &str) -> String {
    format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: \"{etag}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len())
}

fn visitor_json(token: &str, port: u16, exit_state: &str) -> String {
    serde_json::json!({
        "server_addr": "frps.example.com", "server_port": 7003, "tls_server_name": "frps.example.com",
        "ca_pem": CA, "auth_token": token, "proxy_name": format!("ccproxy-nat-direct-{port}"),
        "secret_key": "scoped-key-0123456789abcdef", "bind_addr": "127.0.0.1", "bind_port": port,
        "exit_state": exit_state,
    }).to_string()
}

fn singbox_json(server: &str, port: u16) -> String {
    serde_json::json!({"outbounds": [{"type": "vless", "tag": "egress", "server": server, "server_port": port}]}).to_string()
}

fn relay_json(port: u16) -> String {
    serde_json::json!({
        "id": 17, "revision": 7, "name": "Hong Kong relay", "region": "HK",
        "server_addr": "relay.example.com", "server_port": 7003, "tls_server_name": "relay.example.com",
        "ca_pem": CA, "auth_token": "frps-token-0123456789abcdef", "proxy_name": "relay-hk-exit",
        "secret_key": "scoped-key-0123456789abcdef", "bind_addr": "127.0.0.1", "bind_port": port,
        "exit_state": "ready",
    }).to_string()
}

fn state(tag: &str) -> Paths {
    let d = std::env::temp_dir().join(format!("ccproxy-visitor-sync-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    Paths::new(Some(d)).unwrap()
}

fn signed_in(paths: &Paths, url: &str) -> Session {
    let s = Session::new(url.into(), "bob".into(), "bob-mac".into(), "device-token".into());
    s.save(paths).unwrap();
    s
}

fn config_files(paths: &Paths) -> Vec<std::path::PathBuf> {
    vec![paths.visitor_toml(), paths.visitor_ca(), paths.visitor_token(), paths.visitor_info(), paths.visitor_etag()]
}

#[test]
fn visitor_settings_follow_the_control_plane() {
    let paths = state("follow");
    let srv = server();
    let session = signed_in(&paths, &srv.url);

    srv.route("/v1/xtcp-visitor", ok("v1", &visitor_json("frps-token-0123456789abcdef", 20440, "pending")));
    assert_eq!(sync_visitor(&paths, &session).unwrap(), VisitorSync::Updated);
    for p in config_files(&paths) {
        assert!(p.exists(), "{}", p.display());
        #[cfg(unix)]
        if p != paths.visitor_etag() {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600, "{}", p.display());
        }
    }
    let toml = fs::read_to_string(paths.visitor_toml()).unwrap();
    assert!(toml.contains("bindPort = 20440") && !toml.contains("frps-token-0123456789abcdef"), "{toml}");
    assert!(toml.contains(&format!("{:?}", paths.visitor_ca().display().to_string())), "the CA path is the local file: {toml}");
    assert_eq!(fs::read_to_string(paths.visitor_ca()).unwrap(), CA);
    assert_eq!(visitor::read_info(&paths).unwrap().exit_state, "pending");
    let fp = visitor::fingerprint(&paths).unwrap();

    // The next poll sends the ETag; 304 changes nothing.
    srv.route("/v1/xtcp-visitor", status(304, ""));
    assert_eq!(sync_visitor(&paths, &session).unwrap(), VisitorSync::Unchanged);
    assert_eq!(srv.seen.lock().unwrap().last().unwrap().1, "\"v1\"");

    // The exit host confirmed its mapping: new ETag, same frpc configuration (no restart needed).
    srv.route("/v1/xtcp-visitor", ok("v2", &visitor_json("frps-token-0123456789abcdef", 20440, "ready")));
    assert_eq!(sync_visitor(&paths, &session).unwrap(), VisitorSync::Updated);
    assert_eq!(visitor::fingerprint(&paths).unwrap(), fp);
    assert_eq!(visitor::read_info(&paths).unwrap().exit_state, "ready");

    // The frps token is rotated: the configuration the guard runs changes.
    srv.route("/v1/xtcp-visitor", ok("v3", &visitor_json("frps-token-rotated-0123456789", 20440, "ready")));
    assert_eq!(sync_visitor(&paths, &session).unwrap(), VisitorSync::Updated);
    assert_ne!(visitor::fingerprint(&paths).unwrap(), fp);

    // A malformed answer is refused and leaves the working files alone.
    srv.route("/v1/xtcp-visitor", ok("bad", &visitor_json("{{ .Envs.HOME }}-0123456789", 20440, "ready")));
    assert!(sync_visitor(&paths, &session).is_err());
    assert_eq!(fs::read_to_string(paths.visitor_token()).unwrap(), "frps-token-rotated-0123456789");

    // Moved to a public-entry host: 204 removes the visitor.
    srv.route("/v1/xtcp-visitor", status(204, ""));
    assert_eq!(sync_visitor(&paths, &session).unwrap(), VisitorSync::NotNeeded);
    assert!(config_files(&paths).iter().all(|p| !p.exists()));
    assert!(!visitor::required(&paths));

    // 409: the reason is kept for the app, the files go.
    srv.route("/v1/xtcp-visitor", ok("v4", &visitor_json("frps-token-0123456789abcdef", 20440, "ready")));
    sync_visitor(&paths, &session).unwrap();
    srv.route("/v1/xtcp-visitor", status(409, r#"{"error":"your exit IP has no XTCP mapping yet; ask the admin"}"#));
    assert_eq!(sync_visitor(&paths, &session).unwrap(),
               VisitorSync::Unavailable("your exit IP has no XTCP mapping yet; ask the admin".into()));
    assert!(config_files(&paths).iter().all(|p| !p.exists()));

    // 401: the session and everything derived from it go.
    srv.route("/v1/xtcp-visitor", ok("v5", &visitor_json("frps-token-0123456789abcdef", 20440, "ready")));
    sync_visitor(&paths, &session).unwrap();
    srv.route("/v1/xtcp-visitor", status(401, ""));
    assert_eq!(sync_visitor(&paths, &session).unwrap(), VisitorSync::SignedOut);
    assert!(Session::load(&paths).is_none());
    assert!(visitor::files(&paths).iter().all(|p| !p.exists()));
    fs::remove_dir_all(&paths.dir).unwrap();
}

#[test]
fn the_combined_sync_requires_the_tunnel_to_dial_the_visitor() {
    let paths = state("combined");
    let srv = server();
    let session = signed_in(&paths, &srv.url);

    // A public-entry host: the config alone, no visitor.
    srv.route("/v1/config", ok("c1", &singbox_json("203.0.113.5", 20440)));
    srv.route("/v1/xtcp-visitor", status(204, ""));
    assert_eq!(sync_with_visitor(&paths, &session, "app").unwrap(), SyncOutcome::Updated);
    assert!(!visitor::required(&paths));

    // An XTCP host whose public entry is 127.0.0.1: visitor written.
    srv.route("/v1/config", ok("c2", &singbox_json("127.0.0.1", 20440)));
    srv.route("/v1/xtcp-visitor", ok("v1", &visitor_json("frps-token-0123456789abcdef", 20440, "ready")));
    assert_eq!(sync_with_visitor(&paths, &session, "app").unwrap(), SyncOutcome::Updated);
    assert!(visitor::required(&paths));

    // Only the visitor changed: still Updated.
    srv.route("/v1/config", status(304, ""));
    srv.route("/v1/xtcp-visitor", ok("v2", &visitor_json("frps-token-rotated-0123456789", 20440, "ready")));
    assert_eq!(sync_with_visitor(&paths, &session, "app").unwrap(), SyncOutcome::Updated);
    srv.route("/v1/xtcp-visitor", status(304, ""));
    assert_eq!(sync_with_visitor(&paths, &session, "app").unwrap(), SyncOutcome::Unchanged);

    // The tunnel config dials another address: a distinct, explained failure, and no visitor left behind.
    srv.route("/v1/config", ok("c3", &singbox_json("203.0.113.5", 20440)));
    srv.route("/v1/xtcp-visitor", ok("v3", &visitor_json("frps-token-0123456789abcdef", 20440, "ready")));
    match sync_with_visitor(&paths, &session, "app").unwrap() {
        SyncOutcome::XtcpUnavailable(m) => assert!(m.contains("127.0.0.1") && m.contains("20440"), "{m}"),
        other => panic!("{other:?}"),
    }
    assert!(!visitor::required(&paths));

    // No exit assigned: the visitor goes with the config.
    srv.route("/v1/config", ok("c4", &singbox_json("127.0.0.1", 20440)));
    srv.route("/v1/xtcp-visitor", ok("v4", &visitor_json("frps-token-0123456789abcdef", 20440, "ready")));
    sync_with_visitor(&paths, &session, "app").unwrap();
    srv.route("/v1/config", status(409, r#"{"error":"no exit"}"#));
    assert_eq!(sync_with_visitor(&paths, &session, "app").unwrap(), SyncOutcome::Unassigned("no exit".into()));
    assert!(!visitor::required(&paths) && !paths.config().exists());
    fs::remove_dir_all(&paths.dir).unwrap();
}

#[test]
fn a_relay_selection_rewrites_the_egress_to_its_local_stcp_visitor() {
    let paths = state("relay");
    let srv = server();
    let session = signed_in(&paths, &srv.url);
    set_route_preference(&paths, &session, RoutePreference::Relay).unwrap();
    srv.route("/v1/relay-route", ok("r1", &relay_json(20440)));
    srv.route("/v1/config", ok("c1", &singbox_json("203.0.113.5", 20440)));
    assert_eq!(sync_with_relay(&paths, &session, "app").unwrap(), SyncOutcome::Updated);
    let config: serde_json::Value = serde_json::from_slice(&fs::read(paths.config()).unwrap()).unwrap();
    assert_eq!(config.pointer("/outbounds/0/server").and_then(|value| value.as_str()), Some("127.0.0.1"));
    assert_eq!(config.pointer("/outbounds/0/server_port").and_then(|value| value.as_u64()), Some(20440));
    let target = visitor::relay_target(&paths).unwrap();
    assert_eq!((target.route_id, target.revision, target.tls_server_name.as_str()), (17, 7, "relay.example.com"));

    srv.route("/v1/relay-route", status(204, ""));
    assert_eq!(sync_with_relay(&paths, &session, "app").unwrap(), SyncOutcome::RelayUnavailable("The selected relay is not available for this exit.".into()));
    assert!(!visitor::required(&paths));
    fs::remove_dir_all(&paths.dir).unwrap();
}

#[test]
fn a_probe_rebinds_its_visitor_without_altering_the_selected_route() {
    let active = state("active-probe-route");
    let scratch = state("isolated-probe-route");
    let srv = server();
    let session = signed_in(&active, &srv.url);
    srv.route("/v1/config", ok("c1", &singbox_json("203.0.113.5", 20440)));
    srv.route("/v1/relay-route?route_id=17", ok("r1", &relay_json(20440)));
    let mut alternative: serde_json::Value = serde_json::from_str(&relay_json(20440)).unwrap();
    alternative["id"] = 25.into();
    srv.route("/v1/relay-route?route_id=25", ok("r2", &alternative.to_string()));
    select_route(&active, &session, RoutePreference::Relay, Some(17)).unwrap();
    assert_eq!(sync_with_route(&active, &session, "app").unwrap(), SyncOutcome::Updated);
    let live_config = fs::read(active.config()).unwrap();
    let live_visitor = fs::read(active.visitor_toml()).unwrap();

    prepare_route_probe(&scratch, &session, RoutePreference::Relay, Some(25), 31001).unwrap();
    assert_eq!(visitor::relay_target(&scratch).unwrap().route_id, 25);
    assert_eq!(visitor::read_info(&scratch).unwrap().bind_port, 31001);
    assert!(fs::read_to_string(scratch.visitor_toml()).unwrap().contains("bindPort = 31001\n"));
    visitor::check_entry(&scratch).unwrap();
    assert!(prepare_route_probe(&active, &session, RoutePreference::Relay, Some(25), 31001).is_err());
    assert_eq!(visitor::relay_target(&active).unwrap().route_id, 17);
    assert_eq!(fs::read(active.config()).unwrap(), live_config);
    assert_eq!(fs::read(active.visitor_toml()).unwrap(), live_visitor);
    fs::remove_dir_all(active.dir).unwrap();
    fs::remove_dir_all(scratch.dir).unwrap();
}

#[test]
fn switching_relay_ids_requests_the_selected_line_and_discards_the_previous_visitor() {
    let paths = state("parallel-relays");
    let srv = server();
    let session = signed_in(&paths, &srv.url);
    srv.route("/v1/config", ok("c1", &singbox_json("203.0.113.5", 20440)));
    srv.route("/v1/relay-route?route_id=17", ok("hk", &relay_json(20440)));
    let mut second: serde_json::Value = serde_json::from_str(&relay_json(20440)).unwrap();
    second["id"] = 25.into();
    second["server_addr"] = "guangzhou.example.com".into();
    srv.route("/v1/relay-route?route_id=25", ok("gz", &second.to_string()));

    select_route(&paths, &session, RoutePreference::Relay, Some(17)).unwrap();
    assert_eq!(sync_with_route(&paths, &session, "app").unwrap(), SyncOutcome::Updated);
    assert_eq!(visitor::relay_target(&paths).unwrap().route_id, 17);

    select_route(&paths, &session, RoutePreference::Relay, Some(25)).unwrap();
    assert!(!visitor::required(&paths));
    assert_eq!(sync_with_route(&paths, &session, "app").unwrap(), SyncOutcome::Updated);
    let target = visitor::relay_target(&paths).unwrap();
    assert_eq!((target.route_id, target.server_addr.as_str()), (25, "guangzhou.example.com"));
    assert!(srv.seen.lock().unwrap().iter().any(|r| r.0 == "/v1/relay-route?route_id=25" && r.1.is_empty()));

    srv.route("/v1/relay-route?route_id=25", ok("wrong", &relay_json(20440)));
    assert!(matches!(sync_with_route(&paths, &session, "app").unwrap(), SyncOutcome::RelayUnavailable(_)));
    assert!(!visitor::required(&paths));
    fs::remove_dir_all(&paths.dir).unwrap();
}

#[test]
fn unavailable_relay_closes_a_public_entry_before_returning() {
    let paths = state("relay-public-gate");
    let srv = server();
    let session = signed_in(&paths, &srv.url);
    set_route_preference(&paths, &session, RoutePreference::Relay).unwrap();
    fs::write(paths.config(), singbox_json("203.0.113.5", 20440)).unwrap();
    srv.route("/v1/relay-route", status(204, ""));
    assert!(matches!(sync_with_relay(&paths, &session, "app").unwrap(), SyncOutcome::RelayUnavailable(_)));
    let config: serde_json::Value = serde_json::from_slice(&fs::read(paths.config()).unwrap()).unwrap();
    assert_eq!(config.pointer("/outbounds/0/server").and_then(|value| value.as_str()), Some("127.0.0.1"));
    fs::remove_dir_all(&paths.dir).unwrap();
}

#[test]
fn a_two_hop_selection_rejects_a_single_hop_reply() {
    let paths = state("chain-on-legacy-controller");
    let srv = server();
    let session = signed_in(&paths, &srv.url);
    set_route_preference(&paths, &session, RoutePreference::RelayChain).unwrap();
    fs::write(paths.config(), singbox_json("203.0.113.5", 20440)).unwrap();
    srv.route("/v1/relay-route", ok("r1", &relay_json(20440)));
    let outcome = sync_with_route(&paths, &session, "app").unwrap();
    assert!(matches!(outcome, SyncOutcome::RelayUnavailable(_)));
    assert!(!visitor::required(&paths));
    let config: serde_json::Value = serde_json::from_slice(&fs::read(paths.config()).unwrap()).unwrap();
    assert_eq!(config.pointer("/outbounds/0/server").and_then(|value| value.as_str()), Some("127.0.0.1"));
    fs::remove_dir_all(&paths.dir).unwrap();
}

#[test]
fn direct_reselection_requests_its_own_config_before_reusing_an_etag() {
    let paths = state("relay-to-direct");
    let srv = server();
    let session = signed_in(&paths, &srv.url);
    set_route_preference(&paths, &session, RoutePreference::Relay).unwrap();
    srv.route("/v1/relay-route", ok("r1", &relay_json(20440)));
    srv.route("/v1/config", ok("c1", &singbox_json("203.0.113.5", 20440)));
    sync_with_relay(&paths, &session, "app").unwrap();
    set_route_preference(&paths, &session, RoutePreference::Direct).unwrap();
    // A conforming server sends the body on an unconditional request.
    srv.route("/v1/config", ok("c1", &singbox_json("203.0.113.5", 20440)));
    srv.route("/v1/xtcp-visitor", status(204, ""));
    assert!(matches!(sync_with_visitor(&paths, &session, "app").unwrap(), SyncOutcome::Updated));
    let config: serde_json::Value = serde_json::from_slice(&fs::read(paths.config()).unwrap()).unwrap();
    assert_eq!(config.pointer("/outbounds/0/server").and_then(|value| value.as_str()), Some("203.0.113.5"));
    assert_eq!(srv.seen.lock().unwrap().iter().rev().find(|r| r.0.split('?').next() == Some("/v1/config")).unwrap().1, "");
    srv.route("/v1/config", status(304, ""));
    assert_eq!(sync_with_visitor(&paths, &session, "app").unwrap(), SyncOutcome::Unchanged);
    fs::remove_dir_all(&paths.dir).unwrap();
}

#[test]
fn relay_preference_follows_the_same_account_and_device_only() {
    let paths = state("relay-preference");
    let session = Session::new("https://cp.example".into(), "alice".into(), "alice-mac".into(), "token".into());
    session.save(&paths).unwrap();
    set_route_preference(&paths, &session, RoutePreference::Relay).unwrap();
    Session::clear(&paths).unwrap();
    let same = Session::new("https://cp.example".into(), "alice".into(), "alice-mac".into(), "fresh".into());
    same.save(&paths).unwrap();
    assert_eq!(ccproxy_core::sync::route_preference(&paths, &same), RoutePreference::Relay);
    let other = Session::new("https://cp.example".into(), "bob".into(), "alice-mac".into(), "other".into());
    assert_eq!(ccproxy_core::sync::route_preference(&paths, &other), RoutePreference::Direct);
    fs::remove_dir_all(&paths.dir).unwrap();
}

/// What the desktop app runs on Connect, with the real sync and a stub launch.
struct ConnectFx;

impl ccproxy_core::commands::Effects for ConnectFx {
    fn sync(&self, paths: &Paths, session: &Session) -> anyhow::Result<SyncOutcome> {
        sync_with_visitor(paths, session, "app")
    }
    fn launch_supervisor(&self, _: &Paths, _: &str) -> anyhow::Result<()> {
        Ok(())
    }
    fn remote_logout(&self, _: &Session) -> anyhow::Result<()> {
        Ok(())
    }
}

/// PR #64 review: a desktop release that ships ahead of the server must still connect. A control plane from before
/// issue #61 answers 404 for /v1/xtcp-visitor; the client then behaves as before the feature.
#[test]
fn an_older_control_plane_without_the_visitor_endpoint_still_connects() {
    use ccproxy_core::commands::{connect, ConnectError, Connected, Tunnel};
    let paths = state("older");
    let srv = server();
    let session = signed_in(&paths, &srv.url);
    // The old server's router: 404 with its JSON error body.
    srv.route("/v1/xtcp-visitor", status(404, r#"{"error":"not found"}"#));

    // A public-entry host: Connect succeeds as it did before.
    srv.route("/v1/config", ok("c1", &singbox_json("203.0.113.5", 20440)));
    let tunnel = Tunnel::default();
    assert_eq!(connect(&paths, &tunnel, &ConnectFx), Ok(Connected::Started));
    assert!(paths.config().exists() && !visitor::required(&paths));
    assert_eq!(sync_visitor(&paths, &session).unwrap(), VisitorSync::Unsupported);
    tunnel.request_stop(&paths).unwrap();
    tunnel.release_if_stopped(&paths);

    // An XTCP host with a hand-run visitor (public entry 127.0.0.1): Connect still succeeds, the app runs no visitor.
    srv.route("/v1/config", ok("c2", &singbox_json("127.0.0.1", 20440)));
    assert_eq!(connect(&paths, &tunnel, &ConnectFx), Ok(Connected::Started));
    assert!(!visitor::required(&paths));
    tunnel.request_stop(&paths).unwrap();
    tunnel.release_if_stopped(&paths);

    // Visitor files from a newer server that was rolled back are dropped, not run against the old one.
    srv.route("/v1/xtcp-visitor", ok("v1", &visitor_json("frps-token-0123456789abcdef", 20440, "ready")));
    assert_eq!(sync_with_visitor(&paths, &session, "app").unwrap(), SyncOutcome::Updated);
    assert!(visitor::required(&paths));
    srv.route("/v1/config", status(304, ""));
    srv.route("/v1/xtcp-visitor", status(404, r#"{"error":"not found"}"#));
    assert_eq!(sync_with_visitor(&paths, &session, "app").unwrap(), SyncOutcome::Unchanged);
    assert!(!visitor::required(&paths));

    // Real service errors and authentication keep their normal handling.
    srv.route("/v1/xtcp-visitor", status(500, r#"{"error":"internal server error"}"#));
    match connect(&paths, &tunnel, &ConnectFx) {
        Err(ConnectError::Configuration(m)) => assert!(m.contains("internal server error"), "{m}"),
        other => panic!("a 500 must fail Connect: {other:?}"),
    }
    srv.route("/v1/xtcp-visitor", status(503, ""));
    assert!(sync_with_visitor(&paths, &session, "app").is_err());
    srv.route("/v1/xtcp-visitor", status(401, ""));
    assert_eq!(connect(&paths, &tunnel, &ConnectFx), Err(ConnectError::SessionExpired));
    assert!(Session::load(&paths).is_none());
    fs::remove_dir_all(&paths.dir).unwrap();
}

#[test]
fn exit_dns_preference_survives_sign_in_and_refuses_an_old_split_dns_response() {
    use ccproxy_core::sync::sync_once;
    let paths = state("exit-dns");
    let srv = server();
    assert!(!paths.exit_dns().unwrap());
    fs::write(paths.etag(), "old-client-tag").unwrap();
    fs::write(paths.visitor_etag(), "old-visitor-tag").unwrap();
    paths.set_exit_dns(true).unwrap();
    assert!(!paths.etag().exists() && !paths.visitor_etag().exists());
    let session = signed_in(&paths, &srv.url);
    assert!(paths.exit_dns().unwrap());
    let split = include_str!("fixtures/app-domains.json");
    srv.route("/v1/config", ok("split", split));
    assert!(sync_once(&paths, &session, "app").is_err());
    assert!(!paths.config().exists());
    fs::write(paths.config(), split).unwrap();
    fs::write(paths.etag(), "split").unwrap();
    srv.route("/v1/config", status(304, ""));
    assert!(sync_once(&paths, &session, "app").is_err());
    let lock = ccproxy_core::commands::try_connection_lock(&paths).unwrap().unwrap();
    assert!(paths.set_exit_dns(false).is_err());
    drop(lock);
    paths.set_exit_dns(false).unwrap();
    assert!(!paths.exit_dns().unwrap());
    srv.route("/v1/config", ok("split", split));
    assert_eq!(sync_once(&paths, &session, "app").unwrap(), SyncOutcome::Updated);
    fs::remove_dir_all(paths.dir).unwrap();
}

#[test]
fn exit_dns_requires_a_numeric_relay_entry() {
    let paths = state("exit-dns-relay");
    let srv = server();
    let session = signed_in(&paths, &srv.url);
    paths.set_exit_dns(true).unwrap();
    set_route_preference(&paths, &session, RoutePreference::Relay).unwrap();

    let legacy = relay_json(20440);
    srv.route("/v1/relay-route", ok("old", &legacy));
    assert!(matches!(visitor::sync_relay(&paths, &session).unwrap(), VisitorSync::Unavailable(_)));
    assert!(!paths.visitor_toml().exists());

    let mut pinned: serde_json::Value = serde_json::from_str(&legacy).unwrap();
    pinned["server_addr"] = "203.0.113.4".into();
    srv.route("/v1/relay-route?exit_dns=1", ok("pinned", &pinned.to_string()));
    assert_eq!(visitor::sync_relay(&paths, &session).unwrap(), VisitorSync::Updated);
    let target = visitor::relay_target(&paths).unwrap();
    assert_eq!(target.server_addr, "203.0.113.4");
    assert_eq!(target.tls_server_name, "relay.example.com");
    fs::remove_dir_all(paths.dir).unwrap();
}

#[test]
fn exit_dns_requires_numeric_xtcp_bootstrap_endpoints() {
    let paths = state("exit-dns-bootstrap");
    let srv = server();
    let session = signed_in(&paths, &srv.url);
    paths.set_exit_dns(true).unwrap();
    let legacy = visitor_json("frps-token-0123456789abcdef", 20440, "ready");
    srv.route("/v1/xtcp-visitor", ok("old", &legacy));
    assert!(sync_visitor(&paths, &session).is_err());
    assert!(!paths.visitor_toml().exists());

    let mut spec: serde_json::Value = serde_json::from_str(&legacy).unwrap();
    spec["server_addr"] = "203.0.113.2".into();
    spec["stun_address"] = "192.0.2.1:3478".into();
    srv.route("/v1/xtcp-visitor", ok("pinned", &spec.to_string()));
    assert_eq!(sync_visitor(&paths, &session).unwrap(), VisitorSync::Updated);
    let config = fs::read_to_string(paths.visitor_toml()).unwrap();
    assert!(config.contains("natHoleStunServer = \"192.0.2.1:3478\""));
    assert!(config.contains("serverAddr = \"203.0.113.2\""));
    fs::remove_dir_all(paths.dir).unwrap();
}

#[test]
fn only_macos_app_mode_requests_native_peer_policy() {
    let srv = server();
    srv.route("/v1/config", ok("current", "{}"));
    let api = ccproxy_core::api::Api::new(&srv.url).unwrap();
    for mode in ["app", "domain", "proxy"] {
        api.config("device-token", mode, None, false).unwrap();
        let seen = srv.seen.lock().unwrap();
        let query = &seen.last().unwrap().0;
        assert_eq!(
            query.contains("native_peers=1"),
            cfg!(target_os = "macos") && mode == "app"
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn managed_native_peers_follow_etag_changes_and_relay_rewrites() {
    use serde_json::{json, Value};
    let paths = state("managed-peers");
    let srv = server();
    let session = signed_in(&paths, &srv.url);
    let key = "aifree_native_peers";
    let original = include_str!("fixtures/app-domains.json");
    let mut source: Value = serde_json::from_str(original).unwrap();
    source[key] = json!({"addresses":["1.2.3.4"],"prefer_uu":true});
    let read = || serde_json::from_slice::<Value>(&fs::read(paths.config()).unwrap()).unwrap();
    srv.route("/v1/config", ok("peers", &source.to_string()));
    assert_eq!(
        ccproxy_core::sync::sync_once(&paths, &session, "app").unwrap(),
        SyncOutcome::Updated
    );
    assert_eq!(read()[key], source[key]);
    srv.route("/v1/config", status(304, ""));
    assert_eq!(
        ccproxy_core::sync::sync_once(&paths, &session, "app").unwrap(),
        SyncOutcome::Unchanged
    );
    assert_eq!(read()[key], source[key]);
    let mut bad = source.clone();
    bad[key]["addresses"] = json!(["198.18.0.1"]);
    srv.route("/v1/config", ok("invalid", &bad.to_string()));
    assert!(ccproxy_core::sync::sync_once(&paths, &session, "app").is_err());
    assert_eq!(read()[key], source[key]);
    set_route_preference(&paths, &session, RoutePreference::Relay).unwrap();
    srv.route("/v1/relay-route", ok("r1", &relay_json(20440)));
    source[key] = json!({"addresses":["5.6.7.8"],"prefer_uu":false});
    srv.route("/v1/config", ok("other", &source.to_string()));
    assert_eq!(
        sync_with_route(&paths, &session, "app").unwrap(),
        SyncOutcome::Updated
    );
    assert_eq!(read()["outbounds"][0]["server"], "127.0.0.1");
    assert_eq!(read()[key], source[key]);
    ccproxy_core::runtime::accept(&fs::read(paths.config()).unwrap(), &paths.dir.join("cache"))
        .unwrap();
    srv.route("/v1/relay-route", status(304, ""));
    srv.route("/v1/config", ok("cleared", original));
    assert_eq!(
        sync_with_route(&paths, &session, "app").unwrap(),
        SyncOutcome::Updated
    );
    assert!(read().get(key).is_none());
    fs::remove_dir_all(paths.dir).unwrap();
}
