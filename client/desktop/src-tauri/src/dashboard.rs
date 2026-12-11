use crate::{
    assignment_key, exit_probe, latency, launcher, sidecar, App, AppMessage, RelayCatalog,
};
use ccproxy_core::{
    api::{Api, ServicePingSample, ServicePings},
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
use std::time::{Duration, Instant};

const PROBE_BATCH_SIZE: usize = 2;
const SERVICE_REFRESH: Duration = Duration::from_secs(30);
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
    client_to_exit_ms: Option<f64>,
    exit_to_service_ms: Option<f64>,
}

#[derive(Clone, Default, Serialize)]
pub(super) struct Services {
    measuring: bool,
    readings: BTreeMap<&'static str, ServiceMeasurement>,
    exit_time_zone: Option<String>,
    time_zone_mismatch: bool,
}

#[derive(Clone, PartialEq, Eq)]
struct ServiceTarget {
    route: exit_probe::Target,
    assignment: String,
}

struct ExitSamples {
    requested_at: Instant,
    response: ServicePings,
}

#[derive(Default)]
pub(super) struct ServiceChecks {
    target: Option<ServiceTarget>,
    samples: Option<ExitSamples>,
    finished: Option<Instant>,
    measuring: bool,
    requested: bool,
}

fn verified_target(app: &App) -> Option<ServiceTarget> {
    let route = exit_probe::Target::active(app)?;
    let assignment = app.route_assignment(route.session_id())?;
    let exit = route.public_exit(app);
    let expected = app
        .expected_exit
        .lock()
        .unwrap()
        .as_ref()
        .filter(|(id, _)| id == route.session_id())
        .map(|(_, ip)| *ip);
    matches!(exit, exit_probe::PublicExit::Verified(ip) if expected.is_none_or(|expected| expected == ip))
        .then_some(ServiceTarget { route, assignment })
}

#[cfg(any(windows, test))]
fn retry_service_pings(
    direct: anyhow::Result<Option<ServicePings>>,
    fetch_from_exit: impl FnOnce() -> anyhow::Result<Option<ServicePings>>,
) -> anyhow::Result<Option<ServicePings>> {
    direct.or_else(|error| {
        if matches!(
            error.downcast_ref::<ureq::Error>(),
            Some(ureq::Error::Transport(_))
        ) {
            fetch_from_exit()
        } else {
            Err(error)
        }
    })
}

#[cfg(windows)]
fn service_pings_through_exit(
    app: &App,
    target: &ServiceTarget,
    session: &Session,
    api: &Api,
) -> anyhow::Result<Option<ServicePings>> {
    if verified_target(app).as_ref() != Some(target) {
        return Ok(None);
    }
    let origin = url::Url::parse(api.base())?;
    let Some(host) = origin.host() else {
        return Ok(None);
    };
    if origin.scheme() != "https"
        || !origin.username().is_empty()
        || origin.password().is_some()
        || origin.query().is_some()
        || origin.fragment().is_some()
    {
        return Ok(None);
    }
    let host = match host {
        url::Host::Domain(name) => name.to_owned(),
        url::Host::Ipv4(address) => address.to_string(),
        url::Host::Ipv6(address) => address.to_string(),
    };
    let destination = format!("{host}:{}", origin.port().unwrap_or(443));
    let config = latency::active_config(&app.paths.config(), target.route.fingerprint())?;
    let pings = ccproxy_core::probe::via_exit_listener(
        config,
        &sidecar("sing-box"),
        &destination,
        |listener| {
            api.service_pings_at(&session.token, listener)
                .map_err(io::Error::other)
        },
    )?;
    Ok(pings)
}

fn combined_ping(
    path: Option<&latency::Reading>,
    report: Option<&ServicePingSample>,
    elapsed: Duration,
    measuring: bool,
) -> ServiceMeasurement {
    let client_to_exit_ms = path.and_then(latency::Reading::rtt_ms);
    let exit_to_service_ms = report
        .filter(|report| elapsed < Duration::from_millis(report.valid_for_ms))
        .and_then(|report| report.latency_ms)
        .filter(|ms| ms.is_finite() && *ms > 0.0 && *ms <= 5000.0);
    let reading = path
        .zip(exit_to_service_ms)
        .and_then(|(path, ms)| path.add_ping(ms))
        .unwrap_or_else(|| {
            latency::Reading::empty(if measuring {
                latency::State::Pending
            } else {
                latency::State::Unavailable
            })
        });
    ServiceMeasurement {
        reading,
        client_to_exit_ms,
        exit_to_service_ms,
    }
}

pub(super) fn display_services(app: &App, local_zone: Option<&str>) -> Option<Services> {
    let target = verified_target(app)?;
    let (path, path_measuring) = latency::exit_reading(app, &target.route);
    let checks = app.service_checks.lock().unwrap();
    if checks.target.as_ref() != Some(&target) {
        return Some(Services {
            measuring: true,
            ..Services::default()
        });
    }
    let measuring = checks.measuring || path_measuring;
    let exit_time_zone = checks.samples.as_ref().and_then(|samples| {
        let zone = samples.response.exit_time_zone.as_ref()?;
        (samples.requested_at.elapsed() < Duration::from_millis(zone.valid_for_ms))
            .then(|| zone.name.clone())
    });
    let time_zone_mismatch = local_zone
        .zip(exit_time_zone.as_deref())
        .is_some_and(|(local, exit)| super::system_time_zone::zones_differ(local, exit));
    let readings = SERVICES
        .iter()
        .map(|&(service, domain)| {
            let report = checks.samples.as_ref().and_then(|samples| {
                samples
                    .response
                    .readings
                    .iter()
                    .find(|report| report.target == domain)
                    .map(|report| (report, samples.requested_at.elapsed()))
            });
            let (sample, elapsed) =
                report.map_or((None, Duration::ZERO), |(sample, age)| (Some(sample), age));
            (
                service,
                combined_ping(path.as_ref(), sample, elapsed, measuring),
            )
        })
        .collect();
    Some(Services {
        measuring,
        readings,
        exit_time_zone,
        time_zone_mismatch,
    })
}

pub(super) fn request_services(app: &App) {
    let mut checks = app.service_checks.lock().unwrap();
    if !checks.measuring {
        checks.requested = true;
    }
}

pub(super) fn monitor_services(app: Arc<App>) {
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
                    ..ServiceChecks::default()
                };
            }
            if !checks.requested
                && checks
                    .finished
                    .is_some_and(|time| time.elapsed() < SERVICE_REFRESH)
            {
                continue;
            }
            checks.requested = false;
            checks.measuring = true;
        }
        let requested_at = Instant::now();
        let samples = Session::load(&app.paths)
            .filter(|session| session.id == target.route.session_id())
            .and_then(|session| {
                let api = Api::new(&session.server).ok()?;
                let reply = api.service_pings(&session.token);
                #[cfg(windows)]
                let reply = retry_service_pings(reply, || {
                    service_pings_through_exit(&app, &target, &session, &api)
                });
                let reply = reply.ok()??;
                let matched = assignment_key(
                    &session.id,
                    Some(&reply.host),
                    &reply.entry,
                    Some(&reply.egress_ip),
                ) == target.assignment;
                matched.then_some(ExitSamples {
                    requested_at,
                    response: reply,
                })
            });
        let still_current = verified_target(&app).as_ref() == Some(&target);
        let mut checks = app.service_checks.lock().unwrap();
        if still_current {
            checks.samples = samples;
            checks.finished = Some(Instant::now());
            checks.measuring = false;
        } else {
            *checks = ServiceChecks::default();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_a_failed_ping_request_over_the_exit() {
        let error = ureq::get("http://127.0.0.1:0/v1/service-pings")
            .timeout(Duration::from_secs(1))
            .call()
            .unwrap_err();
        let result = retry_service_pings(
            Err(anyhow::Error::from(error).context("reading service pings")),
            || {
                Ok(Some(ServicePings {
                    host: "fixture-exit".into(),
                    entry: ccproxy_core::api::Entry {
                        host: "example.test".into(),
                        port: 443,
                    },
                    egress_ip: "192.0.2.42".into(),
                    exit_time_zone: None,
                    readings: vec![ServicePingSample {
                        target: "claude.ai".into(),
                        latency_ms: Some(12.5),
                        valid_for_ms: 60_000,
                    }],
                }))
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(result.readings[0].latency_ms, Some(12.5));
    }

    #[test]
    fn does_not_retry_an_authorization_failure_or_empty_reply() {
        let forbidden = ureq::Response::new(403, "Forbidden", "").unwrap();
        let error = ureq::Error::Status(403, forbidden);
        let result = retry_service_pings(Err(error.into()), || {
            panic!("retried an authorization failure")
        });
        assert!(result.is_err());
        assert!(
            retry_service_pings(Ok(None), || panic!("retried an empty reply"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn adds_the_active_route_ping_to_the_exit_service_ping() {
        let path = latency::Reading::from_result(Ok(Duration::from_millis(95)));
        let report = ServicePingSample {
            target: "claude.ai".into(),
            latency_ms: Some(12.5),
            valid_for_ms: 60_000,
        };
        let result = combined_ping(Some(&path), Some(&report), Duration::from_secs(1), false);
        let reading = serde_json::to_value(result).unwrap();
        assert_eq!(reading["ms"], 107.5);
        assert_eq!(reading["client_to_exit_ms"], 95.0);
        assert_eq!(reading["exit_to_service_ms"], 12.5);
        assert_eq!(reading["state"], "ok");
    }

    #[test]
    fn omits_the_total_when_either_leg_is_missing_or_expired() {
        let path = latency::Reading::from_result(Ok(Duration::from_millis(95)));
        let report = ServicePingSample {
            target: "claude.ai".into(),
            latency_ms: Some(12.5),
            valid_for_ms: 500,
        };
        let expired = combined_ping(
            Some(&path),
            Some(&report),
            Duration::from_millis(500),
            false,
        );
        assert_eq!(expired.reading.state, latency::State::Unavailable);
        assert_eq!(expired.exit_to_service_ms, None);
        let no_route = combined_ping(None, Some(&report), Duration::ZERO, false);
        assert_eq!(no_route.reading.state, latency::State::Unavailable);
        let no_service = combined_ping(Some(&path), None, Duration::ZERO, true);
        assert_eq!(no_service.reading.state, latency::State::Pending);
    }
}
