use crate::{exit_probe, latency, launcher, sidecar, App, AppMessage, RelayCatalog};
use ccproxy_core::{
    runtime,
    session::{Paths, Session},
    sync::{prepare_route_probe, RoutePreference},
    visitor::{self, VisitorProcess},
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

const PROBE_BATCH_SIZE: usize = 2;
const SERVICES: [(&str, &str); 4] = [
    ("claude", "claude.ai"),
    ("gemini", "gemini.google.com"),
    ("chatgpt", "chatgpt.com"),
    ("grok", "grok.com"),
];

#[derive(Clone, Serialize)]
struct ServiceMeasurement {
    #[serde(flatten)]
    reading: latency::Reading,
    http_status: Option<u16>,
}

#[derive(Clone, Default, Serialize)]
pub(super) struct Services {
    measuring: bool,
    readings: BTreeMap<&'static str, ServiceMeasurement>,
}

#[derive(Default)]
pub(super) struct ServiceChecks {
    target: Option<exit_probe::Target>,
    display: Services,
    requested: bool,
}

fn verified_target(app: &App) -> Option<exit_probe::Target> {
    let target = exit_probe::Target::active(app)?;
    let exit = target.public_exit(app);
    let expected = app
        .expected_exit
        .lock()
        .unwrap()
        .as_ref()
        .filter(|(id, _)| id == target.session_id())
        .map(|(_, ip)| *ip);
    matches!(exit, exit_probe::PublicExit::Verified(ip) if expected.is_none_or(|expected| expected == ip))
        .then_some(target)
}

pub(super) fn display_services(app: &App) -> Option<Services> {
    let target = verified_target(app)?;
    let checks = app.service_checks.lock().unwrap();
    if checks.target.as_ref() == Some(&target) {
        Some(checks.display.clone())
    } else {
        Some(Services {
            measuring: true,
            ..Services::default()
        })
    }
}

pub(super) fn request_services(app: &App) {
    let mut checks = app.service_checks.lock().unwrap();
    if !checks.display.measuring {
        checks.requested = true;
    }
}

pub(super) fn monitor_services(app: Arc<App>) {
    let binary = sidecar("sing-box");
    loop {
        std::thread::sleep(Duration::from_millis(350));
        let Some(target) = verified_target(&app) else {
            *app.service_checks.lock().unwrap() = ServiceChecks::default();
            continue;
        };
        {
            let mut checks = app.service_checks.lock().unwrap();
            if checks.target.as_ref() != Some(&target) {
                *checks = ServiceChecks {
                    target: Some(target.clone()),
                    requested: true,
                    ..ServiceChecks::default()
                };
            }
            if !checks.requested {
                continue;
            }
            checks.requested = false;
            checks.display.measuring = true;
        }
        let config = latency::active_config(&app.paths.config(), target.fingerprint()).ok();
        let mut readings = BTreeMap::new();
        for batch in SERVICES.chunks(PROBE_BATCH_SIZE) {
            if verified_target(&app).as_ref() != Some(&target) {
                break;
            }
            std::thread::scope(|scope| {
                let jobs = batch
                    .iter()
                    .map(|&(service, domain)| {
                        let config = &config;
                        let binary = &binary;
                        (
                            service,
                            scope.spawn(move || {
                                let result = config
                                    .clone()
                                    .ok_or(io::ErrorKind::NotConnected.into())
                                    .and_then(|config| {
                                        latency::service_response(config, binary, domain)
                                    });
                                let http_status = result.as_ref().ok().map(|(_, status)| *status);
                                ServiceMeasurement {
                                    reading: latency::Reading::from_result(
                                        result.map(|(elapsed, _)| elapsed),
                                    ),
                                    http_status,
                                }
                            }),
                        )
                    })
                    .collect::<Vec<_>>();
                for (service, job) in jobs {
                    if let Ok(measurement) = job.join() {
                        readings.insert(service, measurement);
                    }
                }
            });
        }
        if verified_target(&app).as_ref() == Some(&target) {
            app.service_checks.lock().unwrap().display = Services {
                measuring: false,
                readings,
            };
        }
    }
}

#[derive(Clone, Copy, Serialize)]
struct RouteChoice {
    preference: RoutePreference,
    route_id: Option<u64>,
    revision: Option<u64>,
}

fn choices(catalog: &RelayCatalog) -> Vec<RouteChoice> {
    let mut routes = vec![RouteChoice {
        preference: RoutePreference::Direct,
        route_id: None,
        revision: None,
    }];
    if let Some(paths) = &catalog.paths {
        routes.extend(
            paths
                .iter()
                .filter(|path| path.exit_state == "ready")
                .map(|path| RouteChoice {
                    preference: if path.hops.len() >= 2 {
                        RoutePreference::RelayChain
                    } else {
                        RoutePreference::Relay
                    },
                    route_id: Some(path.id),
                    revision: Some(path.revision),
                }),
        );
    } else {
        for (path, preference) in [
            (&catalog.relay, RoutePreference::Relay),
            (&catalog.chain, RoutePreference::RelayChain),
        ] {
            if let Some(path) = path.as_ref().filter(|path| path.exit_state == "ready") {
                routes.push(RouteChoice {
                    preference,
                    route_id: None,
                    revision: Some(path.revision),
                });
            }
        }
    }
    routes
}

#[derive(Serialize)]
struct RouteMeasurement {
    #[serde(flatten)]
    route: RouteChoice,
    #[serde(flatten)]
    reading: latency::Reading,
}

#[derive(Serialize)]
pub(super) struct Comparison {
    assignment: String,
    method: latency::TotalMethod,
    readings: Vec<RouteMeasurement>,
}

fn measure_route(
    session: &Session,
    route: RouteChoice,
    method: latency::TotalMethod,
    exit_dns: bool,
) -> io::Result<Duration> {
    let reserved = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = reserved.local_addr()?.port();
    let scratch = tempfile::tempdir()?;
    let paths = Paths::new(Some(scratch.path().to_owned())).map_err(io::Error::other)?;
    if exit_dns {
        paths.set_exit_dns(true).map_err(io::Error::other)?;
    }
    prepare_route_probe(&paths, session, route.preference, route.route_id, port)
        .map_err(io::Error::other)?;
    std::fs::remove_file(paths.session())?;
    let visitor_needed = visitor::required(&paths);
    if route.revision.is_some_and(|revision| {
        visitor::read_info(&paths).is_none_or(|info| info.route_revision != revision)
    }) {
        return Err(io::Error::other(
            "the relay changed during the route comparison",
        ));
    }
    let cfg = runtime::read_client_config(&paths.config()).map_err(io::Error::other)?;
    let config = runtime::render_route_probe(&cfg).map_err(io::Error::other)?;
    drop(reserved);
    let _guard = visitor_needed
        .then(|| VisitorProcess::start_probe(&paths, &launcher(), latency::EXIT_SETUP_BUDGET))
        .transpose()?;
    latency::compare_path(config, &sidecar("sing-box"), method)
}

fn compare(app: &App) -> Result<Comparison, AppMessage> {
    let _ongoing = app.comparing_routes.try_lock().map_err(|_| {
        AppMessage::OperationFailed("A route comparison is already running.".into())
    })?;
    let session = Session::load(&app.paths).ok_or(AppMessage::SignInRequired)?;
    let assignment = app
        .route_assignment(&session.id)
        .ok_or_else(|| AppMessage::NoEgressAssigned(String::new()))?;
    let current = || {
        Session::is_current(&app.paths, &session.id)
            && app.route_assignment(&session.id).as_ref() == Some(&assignment)
    };
    let catalog = app
        .relay_catalog
        .lock()
        .unwrap()
        .as_ref()
        .filter(|(id, _)| id == &session.id)
        .map(|(_, catalog)| catalog.clone())
        .unwrap_or_default();
    let method = latency::comparison_method(app, &session.id);
    let exit_dns = app
        .paths
        .exit_dns()
        .map_err(|error| AppMessage::OperationFailed(error.to_string()))?;
    let mut readings = Vec::new();
    for batch in choices(&catalog).chunks(PROBE_BATCH_SIZE) {
        if !current() {
            return Err(AppMessage::SessionChangedWhileConnecting);
        }
        std::thread::scope(|scope| {
            let jobs = batch
                .iter()
                .copied()
                .map(|route| {
                    let session = &session;
                    (
                        route,
                        scope.spawn(move || measure_route(session, route, method, exit_dns)),
                    )
                })
                .collect::<Vec<_>>();
            for (route, job) in jobs {
                let reading = latency::Reading::from_result(job.join().unwrap_or_else(|_| {
                    Err(io::Error::other("the route probe stopped unexpectedly"))
                }));
                readings.push(RouteMeasurement { route, reading });
            }
        });
    }
    if !current() {
        return Err(AppMessage::SessionChangedWhileConnecting);
    }
    Ok(Comparison {
        assignment,
        method,
        readings,
    })
}

#[tauri::command]
pub(super) async fn test_all_routes(
    app: tauri::State<'_, Arc<App>>,
) -> Result<Comparison, AppMessage> {
    let app = app.inner().clone();
    tauri::async_runtime::spawn_blocking(move || compare(&app))
        .await
        .map_err(|error| AppMessage::OperationFailed(error.to_string()))?
}
