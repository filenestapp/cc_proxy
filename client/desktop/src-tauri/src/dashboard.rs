use crate::{exit_probe, latency, launcher, sidecar, App, AppMessage, RelayCatalog};
use ccproxy_core::{
    probe::DEADLINE,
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
const SERVICE_SAMPLE_COUNT: usize = 10;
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

#[derive(Default)]
struct ServiceSamples {
    timings: Vec<Duration>,
    last_status: Option<u16>,
    last_error: Option<io::Error>,
}

impl ServiceSamples {
    fn record(&mut self, result: io::Result<(Duration, u16)>) {
        match result {
            Ok((elapsed, status)) if elapsed <= DEADLINE => {
                self.timings.push(elapsed);
                self.last_status = Some(status);
            }
            Ok(_) => self.last_error = Some(io::ErrorKind::TimedOut.into()),
            Err(error) => self.last_error = Some(error),
        }
    }

    fn finish(mut self) -> ServiceMeasurement {
        let reading = match self.timings.len() {
            0 => latency::Reading::from_result(Err(self
                .last_error
                .unwrap_or_else(|| io::ErrorKind::NotConnected.into()))),
            1 | 2 => latency::Reading::from_response(None),
            count => {
                self.timings.sort_unstable();
                let total = self.timings[1..count - 1].iter().sum::<Duration>();
                latency::Reading::from_response(Some(total / (count - 2) as u32))
            }
        };
        ServiceMeasurement {
            reading,
            http_status: self.last_status,
        }
    }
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

fn measure_services(
    is_current: impl Fn() -> bool,
    probe: impl Fn(&'static str) -> io::Result<(Duration, u16)> + Sync,
) -> Option<BTreeMap<&'static str, ServiceMeasurement>> {
    let mut samples: [ServiceSamples; SERVICES.len()] = std::array::from_fn(|_| Default::default());
    let probe = &probe;
    for _ in 0..SERVICE_SAMPLE_COUNT {
        for (batch, samples) in SERVICES
            .chunks(PROBE_BATCH_SIZE)
            .zip(samples.chunks_mut(PROBE_BATCH_SIZE))
        {
            if !is_current() {
                return None;
            }
            std::thread::scope(|scope| {
                let jobs = batch
                    .iter()
                    .map(|&(_, domain)| scope.spawn(move || probe(domain)))
                    .collect::<Vec<_>>();
                for (sample, job) in samples.iter_mut().zip(jobs) {
                    sample.record(job.join().unwrap_or_else(|_| {
                        Err(io::Error::other("the service probe stopped unexpectedly"))
                    }));
                }
            });
        }
    }
    is_current().then(|| {
        SERVICES
            .iter()
            .zip(samples)
            .map(|(&(service, _), samples)| (service, samples.finish()))
            .collect()
    })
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
        let config = latency::active_config(&app.paths.config(), target.fingerprint());
        let readings = measure_services(
            || verified_target(&app).as_ref() == Some(&target),
            |domain| {
                let config = config.as_ref().map_err(|error| error.kind())?;
                latency::service_response(config.clone(), &binary, domain)
            },
        );
        let mut checks = app.service_checks.lock().unwrap();
        if let Some(readings) = readings {
            checks.display = Services {
                measuring: false,
                readings,
            };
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
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn measures_each_service_ten_times_and_discards_both_extremes() {
        let calls: [AtomicUsize; SERVICES.len()] = std::array::from_fn(|_| AtomicUsize::new(0));
        let times = [5000, 700, 100, 800, 200, 900, 300, 600, 400, 500];
        let readings = measure_services(
            || true,
            |host| {
                let index = SERVICES
                    .iter()
                    .position(|&(_, domain)| domain == host)
                    .unwrap();
                let sample = calls[index].fetch_add(1, Ordering::Relaxed);
                Ok((Duration::from_millis(times[sample]), 200))
            },
        )
        .unwrap();

        for ((service, _), calls) in SERVICES.into_iter().zip(calls) {
            assert_eq!(calls.into_inner(), 10);
            let reading = serde_json::to_value(&readings[service]).unwrap();
            assert_eq!(reading["ms"], 550.0);
        }
    }

    #[test]
    fn excludes_timeouts_and_keeps_the_observed_http_status() {
        let mut samples = ServiceSamples::default();
        for ms in [50, 100, 160, 200] {
            samples.record(Ok((Duration::from_millis(ms), 403)));
        }
        samples.record(Ok((DEADLINE + Duration::from_millis(1), 200)));
        for _ in 0..5 {
            samples.record(Err(io::ErrorKind::TimedOut.into()));
        }
        let reading = serde_json::to_value(samples.finish()).unwrap();
        assert_eq!(reading["ms"], 130.0);
        assert_eq!(reading["http_status"], 403);
    }

    #[test]
    fn preserves_reachability_without_a_mean_for_small_samples() {
        let mut samples = ServiceSamples::default();
        samples.record(Ok((Duration::from_millis(10), 302)));
        samples.record(Err(io::ErrorKind::TimedOut.into()));
        let reading = serde_json::to_value(samples.finish()).unwrap();
        assert_eq!(reading["state"], "ok");
        assert_eq!(reading["http_status"], 302);
        assert!(reading["ms"].is_null());

        let mut samples = ServiceSamples::default();
        samples.record(Err(io::ErrorKind::TimedOut.into()));
        let reading = serde_json::to_value(samples.finish()).unwrap();
        assert_eq!(reading["state"], "timeout");
        assert!(reading["ms"].is_null());
    }

    #[test]
    fn discards_measurements_when_the_verified_route_changes() {
        let calls = AtomicUsize::new(0);
        let readings = measure_services(
            || calls.load(Ordering::Relaxed) == 0,
            |_| {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok((Duration::from_millis(10), 200))
            },
        );
        assert_eq!(calls.into_inner(), PROBE_BATCH_SIZE);
        assert!(readings.is_none());
    }
}
