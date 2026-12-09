use crate::{executable, find_sidecar, require_session};
use anyhow::{anyhow, bail, ensure, Context, Result};
use ccproxy_core::{
    api::{Api, Me, RelaySummary},
    probe::{self, TotalMethod},
    runtime,
    session::{Paths, Session},
    supervisor::Status,
    sync::{prepare_route_probe, route_selection, select_route, RoutePreference},
    visitor::{self, Launcher, VisitorProcess},
};
use clap::Subcommand;
use serde::Serialize;
use std::io;
use std::net::{Ipv4Addr, TcpListener};
use std::path::Path;
use std::time::Duration;

#[derive(Subcommand)]
pub enum RouteCommand {
    /// List direct and relay routes assigned to this device.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Select direct, a route ID, or an unambiguous route name.
    Select {
        route: String,
        #[arg(long)]
        json: bool,
    },
    /// Measure one route or all ready routes without changing the selection.
    Test {
        route: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Serialize)]
struct Route {
    key: String,
    name: String,
    kind: RoutePreference,
    id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revision: Option<u64>,
    ready: bool,
    selected: bool,
}

impl Route {
    fn direct(ready: bool, selected: bool) -> Self {
        Self {
            key: "direct".into(),
            name: "Direct".into(),
            kind: RoutePreference::Direct,
            id: None,
            revision: None,
            ready,
            selected,
        }
    }

    fn relay(
        summary: RelaySummary,
        legacy: Option<RoutePreference>,
        selection: (RoutePreference, Option<u64>),
    ) -> Self {
        let kind = legacy.unwrap_or_else(|| {
            if summary.hops.len() >= 2 {
                RoutePreference::RelayChain
            } else {
                RoutePreference::Relay
            }
        });
        let id = legacy.is_none().then_some(summary.id);
        let key = id.map(|id| id.to_string()).unwrap_or_else(|| match kind {
            RoutePreference::RelayChain => "chain".into(),
            _ => "relay".into(),
        });
        let name = summary
            .display_name
            .as_deref()
            .filter(|name| !name.trim().is_empty())
            .unwrap_or(&summary.name);
        Self {
            key,
            name: name.chars().filter(|ch| !ch.is_control()).collect(),
            kind,
            id,
            revision: (summary.revision > 0).then_some(summary.revision),
            ready: summary.exit_state == "ready",
            selected: kind == selection.0
                && (id.is_none()
                    || id == selection.1
                    || (selection.1.is_none() && summary.legacy_default)),
        }
    }
}

fn assignment(api: &Api, session: &Session) -> Result<Me> {
    api.me(&session.token)?
        .context("The saved device session is no longer accepted.")
}

fn list(paths: &Paths, session: &Session, api: &Api, me: &Me) -> Result<Vec<Route>> {
    let selection = route_selection(paths, session);
    let mut routes = vec![Route::direct(
        me.entry.is_some(),
        selection.0 == RoutePreference::Direct,
    )];
    if me.entry.is_none() {
        return Ok(routes);
    }
    if let Some(paths) = api.relay_paths(&session.token)? {
        routes.extend(
            paths
                .into_iter()
                .map(|row| Route::relay(row, None, selection)),
        );
    } else {
        for (kind, chained) in [
            (RoutePreference::Relay, false),
            (RoutePreference::RelayChain, true),
        ] {
            if let Some(relay) = api.relay_summary(&session.token, chained)? {
                routes.push(Route::relay(relay, Some(kind), selection));
            }
        }
    }
    Ok(routes)
}

fn resolve(routes: &[Route], name: &str) -> Result<usize> {
    let name = name.trim();
    if let Some(index) = routes.iter().position(|route| route.key == name) {
        return Ok(index);
    }
    let mut named = routes
        .iter()
        .enumerate()
        .filter(|(_, route)| route.name == name);
    let (index, _) = named
        .next()
        .context("Unknown route. Run aifree routes list.")?;
    ensure!(
        named.next().is_none(),
        "This route name is ambiguous. Select its listed ID."
    );
    Ok(index)
}

#[derive(Serialize)]
struct Measurement {
    route: Route,
    state: &'static str,
    ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failed_at: Option<&'static str>,
}

type ProbeError = (&'static str, io::Error);

fn measure(
    session: &Session,
    route: &Route,
    method: TotalMethod,
    launcher: &Launcher,
    singbox: &Path,
    exit_dns: bool,
) -> Result<Duration, ProbeError> {
    let setup_error = |error| ("route_setup", error);
    let reserved = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(setup_error)?;
    let scratch = tempfile::tempdir().map_err(setup_error)?;
    let paths = Paths::new(Some(scratch.path().to_owned()))
        .map_err(|error| setup_error(io::Error::other(error)))?;
    if exit_dns {
        paths
            .set_exit_dns(true)
            .map_err(|error| setup_error(io::Error::other(error)))?;
    }
    prepare_route_probe(
        &paths,
        session,
        route.kind,
        route.id,
        reserved.local_addr().map_err(setup_error)?.port(),
    )
    .map_err(|error| setup_error(io::Error::other(error)))?;
    std::fs::remove_file(paths.session()).map_err(setup_error)?;
    if route.revision.is_some_and(|revision| {
        visitor::read_info(&paths).is_none_or(|info| info.route_revision != revision)
    }) {
        return Err(setup_error(io::Error::other(
            "the route changed while preparing the probe",
        )));
    }
    let config = runtime::read_client_config(&paths.config())
        .map_err(|error| setup_error(io::Error::other(error)))?;
    let outbound = runtime::render_route_probe(&config)
        .map_err(|error| setup_error(io::Error::other(error)))?;
    drop(reserved);
    let _visitor = visitor::required(&paths)
        .then(|| VisitorProcess::start_probe(&paths, launcher, probe::EXIT_SETUP_BUDGET))
        .transpose()
        .map_err(|error| ("visitor_startup", error))?;
    probe::compare_path(outbound, singbox, method).map_err(|error| ("exit_response", error))
}

fn test(
    paths: &Paths,
    session: &Session,
    api: &Api,
    me: &Me,
    mut routes: Vec<Route>,
    selector: Option<String>,
    json: bool,
) -> Result<()> {
    ensure!(
        me.entry.is_some(),
        "No exit has been assigned to this device."
    );
    if let Some(selector) = selector {
        let index = resolve(&routes, &selector)?;
        routes = vec![routes.swap_remove(index)];
    }
    let method = if api.enable_exit_latency(&session.token).unwrap_or(false) {
        TotalMethod::Exit
    } else {
        TotalMethod::Https
    };
    let singbox = find_sidecar(None, "sing-box");
    let exit_dns = paths.exit_dns()?;
    let launcher = Launcher {
        cli: executable()?,
        frpc: find_sidecar(None, "frpc"),
    };
    let mut readings = Vec::with_capacity(routes.len());
    for route in routes {
        ensure!(
            Session::is_current(paths, &session.id),
            "The device session changed during the comparison."
        );
        let (state, ms, failed_at) = if route.ready {
            match measure(session, &route, method, &launcher, &singbox, exit_dns) {
                Ok(duration) if duration <= probe::DEADLINE => (
                    "ok",
                    Some((duration.as_secs_f64() * 1000.).max(0.001)),
                    None,
                ),
                Ok(_) => ("timeout", None, Some("exit_response")),
                Err((stage, error))
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    ("timeout", None, Some(stage))
                }
                Err((stage, _)) => ("unavailable", None, Some(stage)),
            }
        } else {
            ("not_ready", None, None)
        };
        readings.push(Measurement {
            route,
            state,
            ms,
            failed_at,
        });
    }
    let current = assignment(api, session)?;
    ensure!(
        Session::is_current(paths, &session.id)
            && current.entry == me.entry
            && current.egress_ip == me.egress_ip,
        "The exit assignment changed during the comparison."
    );
    readings.sort_by(|a, b| {
        a.ms.unwrap_or(f64::INFINITY)
            .total_cmp(&b.ms.unwrap_or(f64::INFINITY))
    });
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(
                &serde_json::json!({"method": method, "readings": readings})
            )?
        );
    } else {
        println!(
            "{}",
            match method {
                TotalMethod::Exit => "Exit round trip",
                TotalMethod::Https => "HTTPS via exit",
            }
        );
        for row in readings {
            let reading =
                row.ms
                    .map(|ms| format!("{ms:.1} ms"))
                    .unwrap_or_else(|| match row.failed_at {
                        Some(stage) => format!("{} ({})", row.state, stage.replace('_', " ")),
                        None => row.state.into(),
                    });
            println!("{:<8} {:<13} {}", row.route.key, reading, row.route.name);
        }
    }
    Ok(())
}

pub fn run(paths: &Paths, command: RouteCommand) -> Result<()> {
    let session = require_session(paths)?;
    let api = Api::new(&session.server)?;
    let (me, routes) = if matches!(&command, RouteCommand::Select { route, .. } if route.trim() == "direct")
    {
        (None, vec![Route::direct(true, false)])
    } else {
        let me = assignment(&api, &session)?;
        let routes = list(paths, &session, &api, &me)?;
        (Some(me), routes)
    };
    match command {
        RouteCommand::List { json } => {
            if json {
                println!("{}", serde_json::to_string_pretty(&routes)?);
            } else {
                for route in routes {
                    println!(
                        "{} {:<8} {:<11} {}",
                        if route.selected { "*" } else { " " },
                        route.key,
                        if route.ready { "ready" } else { "unavailable" },
                        route.name
                    );
                }
            }
        }
        RouteCommand::Select { route, json } => {
            let selected = &routes[resolve(&routes, &route)?];
            if !selected.ready {
                bail!("The selected route is not ready.");
            }
            select_route(paths, &session, selected.kind, selected.id)?;
            let active = Status::for_paths(paths).is_some_and(|status| status.is_active());
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "selected": selected.key, "controller_active": active
                    }))?
                );
            } else {
                println!("Selected {} ({}).", selected.name, selected.key);
                if active {
                    println!("The running controller will apply the selection.");
                }
            }
        }
        RouteCommand::Test { route, json } => {
            return test(
                paths,
                &session,
                &api,
                me.as_ref().ok_or_else(|| anyhow!("No exit assigned"))?,
                routes,
                route,
                json,
            )
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_ids_are_unambiguous_when_names_repeat() {
        let duplicate = |id: u64| Route {
            key: id.to_string(),
            name: "Transit".into(),
            id: Some(id),
            kind: RoutePreference::Relay,
            revision: Some(1),
            ready: true,
            selected: false,
        };
        let routes = [Route::direct(true, true), duplicate(3), duplicate(4)];
        assert_eq!(resolve(&routes, "direct").unwrap(), 0);
        assert_eq!(resolve(&routes, "4").unwrap(), 2);
        assert!(resolve(&routes, "Transit").is_err());
    }
}
