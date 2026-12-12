// aifree desktop app: sign in, connect, see where your traffic exits.
//
// This process never runs privileged. On connect it asks the OS (one password / UAC prompt) to start the bundled
// `aifree tunnel` supervisor, then only writes files the supervisor reads: the sing-box config (kept current by
// polling the control plane), a heartbeat every few seconds, and a stop file on disconnect or exit.
//
// When the exit host uses XTCP, the app also runs the bundled frpc as the visitor, unprivileged, through the
// `aifree visitor` guard (ccproxy_core::visitor): started once the supervisor reports the TUN running, and the tunnel
// counts as connected only when the visitor listens and the first direct path is open. It stops on disconnect,
// sign-out, exit and when the app dies (the guard sees its stdin close).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod dashboard;
mod exit_probe;
mod geography;
mod latency;
mod netcheck;
mod subscription;
mod system_time_zone;
mod tray;
mod updates;

use anyhow::Result;
use ccproxy_core::api::{Api, Entry, LoginError, RelaySummary as RelayView, SubscriptionAccess, SubscriptionDenied};
use ccproxy_core::commands::{self, touch, ConnectError, Connected, Effects, LoggedOut, Tunnel, HEARTBEAT_TIMEOUT_SECS};
use ccproxy_core::session::{Paths, Session};
use ccproxy_core::supervisor::Status;
use ccproxy_core::sync::{pinned_relay_id, route_preference, select_route, sync_with_route, RoutePreference, SyncOutcome};
use ccproxy_core::visitor::{self, Launcher, VisitorProcess};
use ccproxy_core::{control_plane_url, default_device_name, elevate, platform, DEFAULT_MODE};
use exit_probe::{FailureReport, Observation, PublicExit};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::Manager;

const HEARTBEAT_EVERY: Duration = Duration::from_secs(5);
const SYNC_EVERY: Duration = Duration::from_secs(30);

fn assignment_key(session: &str, host: Option<&str>, entry: &Entry, ip: Option<&str>) -> String {
    let host = host.unwrap_or_default();
    let ip = ip.unwrap_or_default();
    format!("{session}/{host}/{}/{}/{ip}", entry.host, entry.port)
}

struct App {
    paths: Paths,
    sign_in_server: String,
    /// Whether this process owns the shared client connection.
    tunnel: Tunnel,
    message: Mutex<Option<AppMessage>>,
    subscription: Mutex<Option<subscription::Cache>>,
    /// Last assignment check from the control plane, keyed by session id.
    assignment: Mutex<Option<(String, Option<String>)>>,
    expected_exit: Mutex<Option<(String, std::net::Ipv4Addr)>>,
    latency_device: Mutex<Option<latency::Capability>>,
    relay_catalog: Mutex<Option<(String, RelayCatalog)>>,
    exit_observation: Mutex<Option<Observation>>,
    geography: Mutex<Option<geography::Observation>>,
    latency: Mutex<latency::Cache>,
    service_checks: Mutex<dashboard::ServiceChecks>,
    comparing_routes: Mutex<()>,
    tray_language: Mutex<tray::Language>,
    /// The XTCP visitor guard, when the exit host needs one.
    visitor: Mutex<VisitorProcess>,
}

/// The real effects behind the connect and logout commands (see [`commands`]).
struct DesktopEffects;

impl Effects for DesktopEffects {
    fn sync(&self, paths: &Paths, session: &Session) -> Result<SyncOutcome> {
        sync_with_route(paths, session, DEFAULT_MODE)
    }

    fn launch_supervisor(&self, paths: &Paths, connection_id: &str) -> Result<()> {
        let args = elevate::tunnel_args(paths, &sidecar("sing-box"), HEARTBEAT_TIMEOUT_SECS, connection_id);
        elevate::launch(&sidecar("aifree"), &args)
    }

    fn remote_logout(&self, session: &Session) -> Result<()> {
        Api::new(&session.server)?.logout(&session.token)
    }
}

// The webview translates message keys. Native and server diagnostics stay available as details.
#[derive(Clone, Serialize)]
#[serde(tag = "key", content = "detail", rename_all = "snake_case")]
enum AppMessage {
    InvalidServer,
    IncorrectCredentials,
    TooManySignInAttempts,
    SignInRejected(String),
    SubscriptionBlocked(SubscriptionAccess),
    ControlPlaneUnreachable(String),
    SessionSaveFailed(String),
    OperationFailed(String),
    SignInRequired,
    SessionExpired,
    SessionChangedWhileConnecting,
    SessionExpiredDisconnected,
    NoEgressAssigned(String),
    EgressRevoked(String),
    ConfigurationUnavailable(String),
    AuthorizationUnavailable(String),
    XtcpUnavailable(String),
    RelayUnavailable(String),
    SignedOut,
}

impl From<LoginError> for AppMessage {
    fn from(error: LoginError) -> Self {
        match error {
            LoginError::WrongCredentials => Self::IncorrectCredentials,
            LoginError::TooManyAttempts => Self::TooManySignInAttempts,
            LoginError::Rejected(detail) => Self::SignInRejected(detail),
            LoginError::Subscription(access) => Self::SubscriptionBlocked(access),
            LoginError::Network(detail) => Self::ControlPlaneUnreachable(detail),
        }
    }
}

impl From<ConnectError> for AppMessage {
    fn from(error: ConnectError) -> Self {
        match error {
            ConnectError::SignInRequired => Self::SignInRequired,
            ConnectError::SessionExpired => Self::SessionExpired,
            ConnectError::Subscription(access) => Self::SubscriptionBlocked(access),
            ConnectError::Unassigned(detail) => Self::NoEgressAssigned(detail),
            ConnectError::Configuration(detail) => Self::ConfigurationUnavailable(detail),
            ConnectError::Authorization(detail) => Self::AuthorizationUnavailable(detail),
            ConnectError::Xtcp(detail) => Self::XtcpUnavailable(detail),
            ConnectError::Relay(detail) => Self::RelayUnavailable(detail),
            ConnectError::Busy | ConnectError::Canceled => Self::OperationFailed(error.to_string()),
        }
    }
}

#[derive(Clone, Default, Serialize)]
struct RelayCatalog {
    paths: Option<Vec<RelayView>>,
    relay: Option<RelayView>,
    chain: Option<RelayView>,
}

impl RelayCatalog {
    fn fetch(api: &Api, token: &str) -> Result<Self> {
        if let Some(paths) = api.relay_paths(token)? {
            return Ok(Self { paths: Some(paths), ..Self::default() });
        }
        Ok(Self { paths: None, relay: api.relay_summary(token, false)?, chain: api.relay_summary(token, true)? })
    }
}

#[derive(Default, Serialize)]
struct RouteView {
    requested: RoutePreference,
    requested_id: Option<u64>,
    effective: Option<String>,
    generation: Option<String>,
    #[serde(flatten)]
    catalog: RelayCatalog,
}
#[derive(Serialize)]
struct View {
    exit_dns: bool,
    rule_protection_supported: bool,
    rule_protection_enabled: bool,
    protected_traffic_blocked: bool,
    signed_in: bool,
    login_username: Option<String>,
    subscription: Option<SubscriptionAccess>,
    subscription_unavailable: bool,
    device: String,
    route_assignment: Option<String>,
    has_assignment: bool,
    public_exit: PublicExit,
    exit_probe_failure: Option<FailureReport>,
    latency: Option<latency::Display>,
    services: Option<dashboard::Services>,
    /// idle | connecting | running | stopped | failed
    tunnel: String,
    tunnel_message: String,
    want_connected: bool,
    route: RouteView,
    topology_geo: geography::TopologyGeo,
    system_time_zone: Option<String>,
    message: Option<AppMessage>,
}

fn visitor_route(info: Option<&visitor::VisitorInfo>) -> RoutePreference {
    match info {
        Some(info) if info.transport == "relay" && info.hops.len() >= 2 => RoutePreference::RelayChain,
        Some(info) if info.transport == "relay" => RoutePreference::Relay,
        _ => RoutePreference::Direct,
    }
}

fn launcher() -> Launcher {
    Launcher { cli: sidecar("aifree"), frpc: sidecar("frpc") }
}

fn sidecar(name: &str) -> PathBuf {
    let exe = std::env::current_exe().unwrap_or_default();
    let dir = exe.parent().map(PathBuf::from).unwrap_or_default();
    dir.join(if cfg!(windows) { format!("{name}.exe") } else { name.to_string() })
}

impl App {
    fn new(paths: Paths, sign_in_server: String) -> Self {
        Self {
            paths,
            sign_in_server,
            tunnel: Tunnel::default(),
            message: Mutex::new(None),
            subscription: Mutex::new(None),
            assignment: Mutex::new(None),
            expected_exit: Mutex::new(None),
            latency_device: Mutex::new(None),
            relay_catalog: Mutex::new(None),
            exit_observation: Mutex::new(None),
            geography: Mutex::new(None),
            latency: Mutex::new(latency::Cache::default()),
            service_checks: Mutex::new(dashboard::ServiceChecks::default()),
            comparing_routes: Mutex::new(()),
            tray_language: Mutex::new(tray::Language::preferred()),
            visitor: Mutex::new(VisitorProcess::default()),
        }
    }

    fn route_assignment(&self, session: &str) -> Option<String> {
        self.assignment.lock().unwrap().as_ref().filter(|(id, _)| id == session)
            .and_then(|(_, assignment)| assignment.clone())
    }

    fn set_message(&self, message: Option<AppMessage>) {
        *self.message.lock().unwrap() = message;
    }

    fn request_stop(&self) -> Result<()> {
        self.tunnel.request_stop(&self.paths)?;
        self.visitor.lock().unwrap().stop();
        *self.exit_observation.lock().unwrap() = None;
        Ok(())
    }

    fn current_status(&self) -> Option<Status> {
        Status::for_paths(&self.paths)
    }

    fn view(&self, online: bool) -> View {
        let session = Session::load(&self.paths);
        let guard = Status::guarded(&self.paths);
        let subscription = self.subscription.lock().unwrap().as_ref()
            .filter(|cache| session.as_ref().is_some_and(|session| session.id == cache.session))
            .cloned()
            .unwrap_or_default();
        let local_zone = system_time_zone::local_iana_zone();
        let mut v = View {
            exit_dns: self.paths.exit_dns().unwrap_or(true),
            rule_protection_supported: ccproxy_core::rule_protection::supported(),
            rule_protection_enabled: self.paths.rule_protection().unwrap_or(false),
            protected_traffic_blocked: guard.is_some_and(|status| status.protected_traffic_blocked()),
            signed_in: session.is_some(),
            login_username: session.as_ref().map(|s| s.login_username.as_ref().unwrap_or(&s.user).clone()),
            subscription: subscription.access,
            subscription_unavailable: subscription.unavailable,
            device: session.as_ref().map(|s| s.device.clone()).unwrap_or_else(default_device_name),
            route_assignment: None,
            has_assignment: false,
            public_exit: PublicExit::NotConnected,
            exit_probe_failure: None,
            latency: latency::display(self),
            services: dashboard::display_services(self, local_zone.as_deref()),
            tunnel: "idle".into(),
            tunnel_message: String::new(),
            want_connected: false,
            route: RouteView { requested: session.as_ref().map(|session| route_preference(&self.paths, session)).unwrap_or_default(),
                requested_id: session.as_ref().and_then(|session| pinned_relay_id(&self.paths, session)),
                ..RouteView::default() },
            topology_geo: geography::display(self, session.as_ref()),
            system_time_zone: local_zone,
            message: self.message.lock().unwrap().clone(),
        };
        if !v.signed_in {
            return v;
        }
        let session = session.expect("signed in");
        if online {
            if let Ok(api) = Api::new(&session.server) {
                let reply = api.me(&session.token);
                let catalog = if matches!(&reply, Ok(Some(_))) {
                    RelayCatalog::fetch(&api, &session.token).ok()
                } else { None };
                let enroll = self.latency_device.lock().unwrap().as_ref().is_none_or(|c| c.needs_refresh(&session.id));
                let capability = if enroll && matches!(&reply, Ok(Some(_))) {
                    api.enable_exit_latency(&session.token).ok()
                } else { None };
                // Apply the reply only if this session is still the signed-in one (review finding CC-07).
                let Ok(_g) = ccproxy_core::session::lock(&self.paths) else {
                    v.message = Some(AppMessage::OperationFailed("Could not lock the device session.".into()));
                    return v;
                };
                if Session::is_current(&self.paths, &session.id) {
                    if let Some(supported) = capability {
                        *self.latency_device.lock().unwrap() = Some(latency::Capability {
                            session: session.id.clone(), supported, checked: Instant::now(),
                        });
                    }
                    match reply {
                        Ok(Some(me)) => {
                            let assignment = me.entry.as_ref().map(|entry| {
                                assignment_key(&session.id, me.host.as_deref(), entry, me.egress_ip.as_deref())
                            });
                            *self.assignment.lock().unwrap() = Some((session.id.clone(), assignment));
                            *self.expected_exit.lock().unwrap() = me.egress_ip.as_deref().and_then(exit_probe::public_ipv4)
                                .map(|ip| (session.id.clone(), ip));
                            if let Some(catalog) = catalog {
                                *self.relay_catalog.lock().unwrap() = Some((session.id.clone(), catalog));
                            }
                            if let Some(username) = me.login_username.filter(|_| session.login_username.is_none()) {
                                if let Err(error) = session.save_login_username_locked(&self.paths, username.clone()) {
                                    eprintln!("Could not save the login username: {error}");
                                }
                                v.login_username = Some(username);
                            }
                        }
                        Ok(None) => {
                            Session::clear_locked(&self.paths);
                            *self.assignment.lock().unwrap() = None;
                            v.signed_in = false;
                            v.message = Some(AppMessage::SessionExpired);
                            return v;
                        }
                        Err(e) => v.message = Some(AppMessage::ControlPlaneUnreachable(e.to_string())),
                    }
                }
            }
        }
        v.route_assignment = self.route_assignment(&session.id);
        v.has_assignment = v.route_assignment.is_some() && v.subscription.as_ref().is_none_or(|access| access.allowed);
        v.route.catalog = self.relay_catalog.lock().unwrap().as_ref()
            .filter(|(id, _)| id == &session.id).map(|(_, catalog)| catalog.clone()).unwrap_or_default();
        let status = self.current_status();
        v.want_connected = commands::connection_requested(&self.paths, status.as_ref());
        if let Some(status) = status {
            if v.want_connected { v.topology_geo.exit = exit_probe::country(self, &session, &status); }
            v.route.generation = status.running_route().map(|(pid, generation)|
                format!("{}:{pid}:{generation}", status.connection_id.as_deref().unwrap_or("")));
            v.tunnel = status.state.clone();
            v.tunnel_message = status.message.clone();
            // On an XTCP exit the tunnel is connected only once the visitor is ready.
            if v.want_connected && status.state == "running" {
                if let Some((state, message)) = visitor::tunnel_view(&self.paths, visitor::guard_for_route(&self.paths, &status)) {
                    v.tunnel = state;
                    v.tunnel_message = message;
                }
            }
            if status.protected_traffic_blocked() && v.tunnel == "running" {
                v.tunnel = "connecting".into();
            }
            if v.want_connected && v.tunnel == "running" {
                (v.public_exit, v.exit_probe_failure) = exit_probe::display(self, &session, &status);
                let expected = self.expected_exit.lock().unwrap().as_ref().filter(|(id, _)| id == &session.id).map(|(_, ip)| *ip);
                let mismatch = matches!((&v.public_exit, expected), (PublicExit::Verified(ip), Some(expected)) if *ip != expected);
                let verified = !mismatch && (matches!(v.public_exit, PublicExit::Verified(_)) ||
                    v.latency.as_ref().is_some_and(latency::Display::verified));
                let info = visitor::read_info(&self.paths);
                let active = visitor_route(info.as_ref());
                if mismatch {
                    v.tunnel = "failed".into();
                    v.tunnel_message = "The observed public exit differs from the assigned address.".into();
                } else if v.route.requested != active
                    || v.route.requested_id.is_some_and(|id| info.as_ref().is_none_or(|route| route.route_id != id))
                {
                    v.tunnel = if matches!(v.message, Some(AppMessage::RelayUnavailable(_))) { "failed" } else { "connecting" }.into();
                } else if active.uses_relay() && !verified {
                    v.tunnel = "connecting".into();
                } else if verified {
                    v.route.effective = Some(match active {
                        RoutePreference::RelayChain => "relay_chain",
                        RoutePreference::Relay => "relay",
                        RoutePreference::Direct if info.is_some() => "p2p_direct",
                        RoutePreference::Direct => "direct",
                    }.into());
                }
            }
        }
        if v.route.requested.uses_relay() && matches!(v.message, Some(AppMessage::RelayUnavailable(_))) {
            v.tunnel = "failed".into();
            v.route.effective = None;
        }
        if v.want_connected && v.tunnel != "running" && v.tunnel != "failed" {
            v.tunnel = "connecting".into();
        }
        v
    }
}

#[derive(Serialize)]
struct DesktopInfo {
    version: String,
    updates_enabled: bool,
    native_peers_supported: bool,
}

#[tauri::command]
fn desktop_info(app: tauri::AppHandle) -> DesktopInfo {
    DesktopInfo {
        version: app.package_info().version.to_string(),
        updates_enabled: updates::configured(app.config()),
        native_peers_supported: cfg!(target_os = "macos"),
    }
}

#[tauri::command]
fn open_account_center() -> Result<(), AppMessage> {
    #[cfg(target_os = "macos")]
    let opener = "/usr/bin/open";
    #[cfg(target_os = "windows")]
    let opener = "explorer.exe";
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let opener = "xdg-open";
    std::process::Command::new(opener).arg("https://app.aifree.sg/account").spawn()
        .map(|_| ())
        .map_err(|error| AppMessage::OperationFailed(error.to_string()))
}

#[tauri::command]
fn system_languages() -> Vec<String> {
    sys_locale::get_locales().collect()
}

#[tauri::command]
fn set_tray_language(app: tauri::State<'_, Arc<App>>, language: tray::Language) {
    *app.tray_language.lock().unwrap() = language;
}

/// `refresh` also checks the current assignment with the control plane, off the main thread.
#[tauri::command]
async fn get_state(app: tauri::State<'_, Arc<App>>, refresh: bool) -> Result<View, AppMessage> {
    let app = app.inner().clone();
    tauri::async_runtime::spawn_blocking(move || app.view(refresh))
        .await
        .map_err(|error| AppMessage::OperationFailed(error.to_string()))
}

#[tauri::command]
async fn login(app: tauri::State<'_, Arc<App>>, username: String, password: String,
               device: Option<String>) -> Result<View, AppMessage> {
    let app = app.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let api = Api::new(&app.sign_in_server).map_err(|_| AppMessage::InvalidServer)?;
        let device = device.filter(|d| !d.trim().is_empty()).unwrap_or_else(default_device_name);
        let username = username.trim();
        let resp = api.login(username, &password, device.trim(), platform())?;
        let mut session = Session::new(api.base().to_string(), resp.user, resp.device, resp.token);
        session.login_username = Some(username.to_owned());
        session.save(&app.paths)
            .map_err(|error| AppMessage::SessionSaveFailed(error.to_string()))?;
        app.set_message(None);
        Ok(app.view(true))
    })
    .await
    .map_err(|error| AppMessage::OperationFailed(error.to_string()))?
}

#[tauri::command]
async fn logout(app: tauri::State<'_, Arc<App>>) -> Result<View, AppMessage> {
    let app = app.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let outcome = commands::logout(&app.paths, &app.tunnel, &DesktopEffects)
            .map_err(|error| AppMessage::OperationFailed(error.to_string()))?;
        app.visitor.lock().unwrap().stop();
        match outcome {
            LoggedOut::SignedOut | LoggedOut::NotSignedIn => app.set_message(Some(AppMessage::SignedOut)),
            // A newer sign-in replaced the session while the server call was in flight: it stays signed in, and
            // its message stays as it is.
            LoggedOut::Superseded => {}
        }
        Ok(app.view(false))
    })
    .await
    .map_err(|error| AppMessage::OperationFailed(error.to_string()))?
}

#[tauri::command]
async fn connect(app: tauri::State<'_, Arc<App>>) -> Result<View, AppMessage> {
    let app = app.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        match commands::connect(&app.paths, &app.tunnel, &DesktopEffects)? {
            // A new Connect retries a visitor configuration that failed before.
            Connected::Started => app.visitor.lock().unwrap().reset(),
            // Signed out or replaced while the config synced: nothing was started for the old session. Return before
            // touching the app message or refreshing online, which would act for the replacement session.
            Connected::Superseded => return Err(AppMessage::SessionChangedWhileConnecting),
        }
        app.set_message(None);
        Ok(app.view(true))
    })
    .await
    .map_err(|error| AppMessage::OperationFailed(error.to_string()))?
}

#[cfg(target_os = "macos")]
fn peer_setting_error(error: ccproxy_core::native_peers::SaveError) -> &'static str {
    use ccproxy_core::native_peers::SaveError;
    match error {
        SaveError::Invalid => "invalid",
        SaveError::ExitConflict => "exit_conflict",
        SaveError::Busy => "busy",
        SaveError::WriteFailed => "save_failed",
    }
}

#[tauri::command]
fn native_uu(app: tauri::State<Arc<App>>, enabled: Option<bool>) -> Result<bool, &'static str> {
    #[cfg(target_os = "macos")]
    {
        use ccproxy_core::native_peers;
        if let Some(enabled) = enabled {
            Session::load(&app.paths).ok_or("save_failed")?;
            native_peers::save_uu(&app.paths, enabled).map_err(peer_setting_error)
        } else {
            native_peers::uu_enabled(&app.paths.dir).map_err(|_| "read_failed")
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (app, enabled);
        Err("unsupported")
    }
}

#[tauri::command]
fn native_peers(app: tauri::State<Arc<App>>, addresses: Option<String>) -> Result<Vec<std::net::Ipv4Addr>, &'static str> {
    #[cfg(target_os = "macos")]
    {
        use ccproxy_core::native_peers;
        if let Some(input) = addresses {
            let session = Session::load(&app.paths).ok_or("save_failed")?;
            let exit = app.expected_exit.lock().unwrap().as_ref()
                .filter(|(id, _)| *id == session.id).map(|(_, ip)| *ip);
            native_peers::save(&app.paths, &input, exit).map_err(peer_setting_error)
        } else {
            native_peers::load(&app.paths.dir).map_err(|_| "read_failed")
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (app, addresses);
        Err("unsupported")
    }
}

#[tauri::command]
fn set_exit_dns(app: tauri::State<Arc<App>>, enabled: bool) -> Result<View, AppMessage> {
    app.paths.set_exit_dns(enabled).map_err(|error| AppMessage::OperationFailed(error.to_string()))?;
    Ok(app.view(false))
}

#[tauri::command]
fn set_rule_protection(app: tauri::State<Arc<App>>, enabled: bool) -> Result<View, AppMessage> {
    app.paths.set_rule_protection(enabled).map_err(|error| AppMessage::OperationFailed(error.to_string()))?;
    Ok(app.view(false))
}

#[tauri::command]
async fn set_route_preference(
    app: tauri::State<'_, Arc<App>>,
    preference: RoutePreference,
    route_id: Option<u64>,
) -> Result<View, AppMessage> {
    let app = app.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let session = Session::load(&app.paths).ok_or(AppMessage::SignInRequired)?;
        select_route(&app.paths, &session, preference, route_id)
            .map_err(|error| AppMessage::OperationFailed(error.to_string()))?;
        *app.exit_observation.lock().unwrap() = None;
        if app.tunnel.owns_connection()
            && commands::connection_requested(&app.paths, app.current_status().as_ref())
        {
            app.visitor.lock().unwrap().stop();
            match sync_with_route(&app.paths, &session, DEFAULT_MODE)
                .map_err(|err| match err.downcast_ref::<SubscriptionDenied>() {
                    Some(denied) => AppMessage::SubscriptionBlocked(denied.0.clone()),
                    None => AppMessage::OperationFailed(err.to_string()),
                })?
            {
                SyncOutcome::RelayUnavailable(detail) => {
                    app.visitor.lock().unwrap().stop();
                    app.set_message(Some(AppMessage::RelayUnavailable(detail)));
                    return Ok(app.view(false));
                }
                SyncOutcome::SignedOut => return Err(AppMessage::SessionExpired),
                SyncOutcome::Unassigned(detail) => return Err(AppMessage::NoEgressAssigned(detail)),
                SyncOutcome::Superseded => return Err(AppMessage::SessionChangedWhileConnecting),
                SyncOutcome::XtcpUnavailable(detail) => return Err(AppMessage::XtcpUnavailable(detail)),
                SyncOutcome::Updated | SyncOutcome::Unchanged => app.visitor.lock().unwrap().reset(),
            }
        }
        app.set_message(None);
        Ok(app.view(true))
    })
    .await
    .map_err(|error| AppMessage::OperationFailed(error.to_string()))?
}

#[tauri::command]
fn disconnect(app: tauri::State<Arc<App>>) -> Result<View, AppMessage> {
    app.request_stop().map_err(|error| AppMessage::OperationFailed(error.to_string()))?;
    app.set_message(None);
    Ok(app.view(false))
}

/// While connected: keep the heartbeat fresh, the config current and, on an XTCP exit, the visitor running.
fn background(app: Arc<App>) {
    let mut last_beat = Instant::now() - HEARTBEAT_EVERY;
    let mut last_sync = Instant::now();
    let launcher = launcher();
    loop {
        std::thread::sleep(Duration::from_millis(500));
        let status = app.tunnel.poll(&app.paths);
        {
            let mut visitor = app.visitor.lock().unwrap();
            // Re-read the requested connection under the visitor lock so Disconnect cannot leave a new guard behind.
            let status = status.as_ref().filter(|_| app.tunnel.wants_connection());
            if let Err(error) = visitor.ensure(&app.paths, &launcher, status) {
                eprintln!("Could not start the XTCP visitor: {error:#}");
            }
        }
        if !app.tunnel.wants_connection() {
            app.tunnel.release_if_stopped(&app.paths);
            continue;
        }
        if last_beat.elapsed() >= HEARTBEAT_EVERY {
            if let Err(error) = touch(&app.paths.heartbeat()) {
                let _ = app.request_stop();
                app.set_message(Some(AppMessage::OperationFailed(error.to_string())));
            }
            last_beat = Instant::now();
        }
        if last_sync.elapsed() >= SYNC_EVERY {
            last_sync = Instant::now();
            if let Some(s) = app.tunnel.session(&app.paths) {
                match sync_with_route(&app.paths, &s, DEFAULT_MODE) {
                    Ok(SyncOutcome::SignedOut) => {
                        let _ = app.request_stop();
                        app.set_message(Some(AppMessage::SessionExpiredDisconnected));
                    }
                    Ok(SyncOutcome::Unassigned(m)) => {
                        let _ = app.request_stop();
                        app.set_message(Some(AppMessage::EgressRevoked(m)));
                    }
                    Ok(SyncOutcome::XtcpUnavailable(m)) => {
                        let _ = app.request_stop();
                        app.set_message(Some(AppMessage::XtcpUnavailable(m)));
                    }
                    Ok(SyncOutcome::RelayUnavailable(m)) => {
                        app.visitor.lock().unwrap().stop();
                        app.set_message(Some(AppMessage::RelayUnavailable(m)));
                    }
                    Ok(SyncOutcome::Updated | SyncOutcome::Unchanged) => {
                        let mut message = app.message.lock().unwrap();
                        if matches!(*message, Some(AppMessage::RelayUnavailable(_))) { *message = None; }
                    }
                    Ok(SyncOutcome::Superseded) => {}
                    Err(_) => {} // offline for a moment: keep running on the current config
                }
            }
        }
    }
}

fn main() {
    #[cfg(target_os = "linux")]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("cli")) {
        use std::os::unix::process::CommandExt;
        let error = std::process::Command::new(sidecar("aifree")).args(std::env::args_os().skip(2)).exec();
        eprintln!("Could not start the aifree CLI: {error}");
        std::process::exit(1);
    }
    let paths = Paths::new(None).expect("state directory");
    let sign_in_server = control_plane_url();
    let app = Arc::new(App::new(paths, sign_in_server));
    let mut builder = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| tray::show_window(app)));
    let context = tauri::generate_context!();
    if updates::configured(context.config()) {
        builder = builder.plugin(tauri_plugin_updater::Builder::new().build());
    }
    builder
        .manage(app)
        .manage(updates::PendingUpdate::default())
        .setup(|app| {
            let state = app.state::<Arc<App>>();
            // Only the primary instance gets here: the single-instance plugin ends a second launch while the app is
            // built, before setup. So this never touches the visitor of an instance that is already connected, and
            // kill_stale itself only removes an frpc whose guard is gone.
            visitor::kill_stale(&state.paths);
            let heartbeat = state.inner().clone();
            let exit = state.inner().clone();
            let timings = state.inner().clone();
            let regions = state.inner().clone();
            let services = state.inner().clone();
            let access = state.inner().clone();
            std::thread::spawn(move || background(heartbeat));
            std::thread::spawn(move || subscription::monitor(access));
            std::thread::spawn(move || exit_probe::monitor(exit));
            std::thread::spawn(move || latency::monitor(timings));
            std::thread::spawn(move || geography::monitor(regions));
            std::thread::spawn(move || dashboard::monitor_services(services));
            updates::start_automatic_updates(app.handle().clone());
            if let Err(error) = tray::install(app.handle(), state.inner().clone()) {
                eprintln!("Could not create the system tray: {error}");
            }
            Ok(())
        })
        .on_window_event(tray::window_event)
        .invoke_handler(tauri::generate_handler![
            desktop_info, native_peers, native_uu, open_account_center, system_languages, set_tray_language, set_exit_dns, set_rule_protection, get_state, login, logout, connect, disconnect, set_route_preference,
            dashboard::test_all_routes,
            latency::test_route_latency, netcheck::run_environment_check, updates::check_for_update, updates::download_update, updates::install_update,
            system_time_zone::get_system_time_zone, system_time_zone::apply_system_time_zone,
            updates::defer_update, updates::update_state,
        ])
        .build(context)
        .expect("building the app")
        .run(|handle, event| match event {
            tauri::RunEvent::Exit => {
                let app = handle.state::<Arc<App>>();
                if app.tunnel.owns_connection() {
                    let _ = app.request_stop();
                }
                app.visitor.lock().unwrap().stop();
            }
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Reopen { has_visible_windows: false, .. } => tray::show_window(handle),
            _ => {}
        });
}
