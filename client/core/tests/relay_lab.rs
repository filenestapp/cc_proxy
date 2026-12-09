//! Use the shipping sync and visitor renderer from a disposable Docker acceptance run.
use ccproxy_core::session::{Paths, Session};
use ccproxy_core::sync::{self, RoutePreference, SyncOutcome};
use std::path::PathBuf;

#[test]
#[ignore = "run by controlplane/test/relay/acceptance.py"]
fn sync_desktop_route_for_lab() {
    let state = PathBuf::from(std::env::var_os("AIFREE_LAB_STATE").expect("isolated lab state directory"));
    let paths = Paths::new(Some(state)).unwrap();
    let server = std::env::var("AIFREE_LAB_CP").unwrap();
    assert!(
        server.starts_with("http://127.0.0.1:"),
        "lab requires a local control-plane port"
    );
    let session = Session::load(&paths).unwrap_or_else(|| {
        let session = Session::new(
            server.clone(),
            "fixture".into(),
            "desktop".into(),
            std::env::var("AIFREE_LAB_TOKEN").unwrap(),
        );
        session.save(&paths).unwrap();
        session
    });
    assert_eq!(session.server, server);
    let pref = match std::env::var("AIFREE_LAB_ROUTE").unwrap().as_str() {
        "direct" => RoutePreference::Direct,
        "relay" => RoutePreference::Relay,
        _ => panic!("unsupported lab route"),
    };
    sync::set_route_preference(&paths, &session, pref).unwrap();
    let outcome = sync::sync_with_route(&paths, &session, "app").unwrap();
    assert!(
        matches!(outcome, SyncOutcome::Updated | SyncOutcome::Unchanged),
        "{outcome:?}"
    );
}
