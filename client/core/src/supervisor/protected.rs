//! Keep rule enforcement alive while the exit transport is stopped or replaced.
use super::{mtime, now, Status, Supervisor, INTERRUPTED};
use crate::{fsguard, probe, rule_protection as policy, runtime, sysdns};
use anyhow::{ensure, Context, Result};
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{atomic::Ordering, mpsc},
    thread,
    time::{Duration, Instant},
};

const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const RETRY: Duration = Duration::from_secs(2);
const HEALTH_INTERVAL: Duration = Duration::from_secs(10);

struct Guard {
    child: Child,
    directory: PathBuf,
    ports: policy::Ports,
    #[cfg(target_os = "macos")]
    interface: Option<String>,
}

impl Guard {
    fn start(s: &Supervisor, spec: &runtime::TunnelSpec) -> Result<Self> {
        let directory = s.o.runtime_dir.join("rule-protection");
        runtime::prepare_protected_dir(&directory, s.o.require_privileged)?;
        write_rules(&directory, spec, s.o.require_privileged)?;
        let ports = policy::Ports::new()?;
        let config = policy::policy_config(spec, &directory, &ports, s.o.bundled_frpc.as_deref());
        #[cfg(target_os = "macos")]
        let (interface, config) = {
            // Pin the interface used by the exit DNS filter for the lifetime of the policy TUN.
            let mut config = config;
            crate::native_peers::apply(&mut config, &s.native_peers, s.prefer_uu);
            let interface =
                s.o.require_privileged
                    .then(crate::macos_dns::available_tunnel_name)
                    .transpose()?;
            if let Some(name) = &interface {
                config["inbounds"][0]["interface_name"] = name.as_str().into();
            }
            (interface, config)
        };
        let log = directory.join("policy.log");
        let child = launch(s, &directory, &log, &config)?;
        let mut guard = Self {
            child,
            directory,
            ports,
            #[cfg(target_os = "macos")]
            interface,
        };
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            ensure!(
                guard.child.try_wait()?.is_none(),
                "The rule protection TUN exited during startup. See {}.",
                log.display()
            );
            if guard.ports.route(false).is_ok() {
                return Ok(guard);
            }
            ensure!(
                Instant::now() < deadline,
                "The rule protection TUN could not confirm its blocked state."
            );
            thread::sleep(Duration::from_millis(100));
        }
    }

    fn stop_worker(&self, s: &mut Supervisor) {
        // Stopping the backend also closes protected traffic if the control socket is unavailable.
        let _ = self.ports.route(false);
        s.stop_child();
        s.running = None;
        clear_exit_dns(s);
    }

    fn resume(&self, s: &mut Supervisor, spec: &runtime::TunnelSpec) -> Result<()> {
        #[cfg(target_os = "macos")]
        if let Some(interface) = self
            .interface
            .as_deref()
            .filter(|_| spec.resolver == runtime::Resolver::Exit)
        {
            s.dns_guard = Some(crate::macos_dns::Guard::install(interface)?);
            s.dns_store = Some(sysdns::exit_resolver()?);
        }
        #[cfg(not(target_os = "macos"))]
        let _ = (s, spec);
        self.ports.route(true)
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            #[cfg(unix)]
            unsafe {
                libc::kill(self.child.id() as libc::pid_t, libc::SIGTERM);
            }
            #[cfg(not(unix))]
            let _ = self.child.kill();
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if matches!(self.child.try_wait(), Ok(Some(_))) {
                    return;
                }
                thread::sleep(Duration::from_millis(50));
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn launch(s: &Supervisor, directory: &Path, log: &Path, config: &Value) -> Result<Child> {
    runtime::verify_protected_dir(directory, s.o.require_privileged)?;
    let log = runtime::open_protected_log(log, s.o.require_privileged)?;
    // Keep local API and SOCKS credentials out of readable Windows runtime files.
    let mut child = Command::new(&s.o.singbox)
        .args(["run", "-c", "stdin", "-D"])
        .arg(directory)
        .stdin(Stdio::piped())
        .stdout(log.try_clone()?)
        .stderr(log)
        .spawn()?;
    let input = child
        .stdin
        .take()
        .context("missing sing-box configuration pipe")?;
    if let Err(error) = serde_json::to_writer(input, config) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error).context("sending the protected sing-box configuration");
    }
    Ok(child)
}

fn write_rules(dir: &Path, spec: &runtime::TunnelSpec, privileged: bool) -> Result<()> {
    runtime::verify_protected_dir(dir, privileged)?;
    for (file, content) in policy::rule_files(spec) {
        let path = dir.join(file);
        let raw = serde_json::to_vec(&content)?;
        if fs::read(&path).ok().as_deref() != Some(raw.as_slice()) {
            runtime::write_protected(&path, &raw, true)?;
        }
    }
    Ok(())
}

fn apply_scoped_dns(spec: &runtime::TunnelSpec, privileged: bool) -> Result<()> {
    if !privileged {
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        let mut names = spec.domains.clone();
        names.extend(spec.exact_domains.iter().cloned());
        names.sort();
        names.dedup();
        let applied = sysdns::apply_resolver_files(Path::new("/etc/resolver"), &names)?;
        ensure!(
            applied.len() == names.len(),
            "Another resolver owns one of the protected domains."
        );
    }
    #[cfg(not(target_os = "macos"))]
    let _ = spec;
    sysdns::flush_cache();
    Ok(())
}

fn clear_exit_dns(s: &mut Supervisor) {
    #[cfg(target_os = "macos")]
    {
        s.dns_store = None;
        s.dns_guard = None;
    }
    #[cfg(not(target_os = "macos"))]
    let _ = s;
}

fn publish(s: &Supervisor, scope: &str, state: &str, verified: bool, detail: &str) -> Result<()> {
    s.guard()?;
    let egress_fingerprint = s
        .running
        .as_ref()
        .filter(|_| state == "running")
        .and_then(|cfg| cfg.pointer("/outbounds/0"))
        .map(runtime::egress_fingerprint);
    let status = Status {
        state: state.into(),
        pid: s.child.as_ref().map(Child::id),
        message: detail.into(),
        updated: now(),
        connection_id: s.o.connection_id.clone(),
        supervisor_pid: Some(std::process::id()),
        route_generation: s.route_generation,
        egress_fingerprint,
        guard_scope: Some(scope.into()),
        guard_verified: verified,
    };
    runtime::write_protected(&s.o.status(), &serde_json::to_vec_pretty(&status)?, false)
}

fn request_id(s: &Supervisor) -> Option<String> {
    let bytes =
        fsguard::read_regular_file(&s.o.stop_file.with_file_name("connection-id"), 64).ok()?;
    let id = String::from_utf8(bytes).ok()?;
    (id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())).then_some(id)
}

pub(super) fn run(mut s: Supervisor, user_directory: PathBuf) -> Result<()> {
    s.status("starting", "Starting rule protection.");
    let outcome = (|| {
        let raw = runtime::read_client_config(&s.o.client_config)?;
        let (spec, _) = runtime::accept(&raw, &s.o.cache())?;
        let mut guard = Guard::start(&s, &spec)?;
        let outcome = apply_scoped_dns(&spec, s.o.require_privileged)
            .and_then(|_| run_workers(&mut s, &mut guard, &user_directory, spec));
        guard.stop_worker(&mut s);
        drop(guard);
        if s.o.require_privileged {
            sysdns::restore();
        }
        outcome
    })();
    if let Err(error) = &outcome {
        s.status("failed", &format!("{error:#}"));
    } else {
        s.status("stopped", "Rule protection ended.");
    }
    outcome
}

fn start_worker(s: &mut Supervisor, guard: &Guard, spec: &mut runtime::TunnelSpec) -> Result<()> {
    // A new listener may never inherit an open selector from the previous transport.
    guard.ports.route(false)?;
    let raw = runtime::read_client_config(&s.o.client_config)?;
    let (next, canonical) = runtime::accept(&raw, &s.o.cache())?;
    if policy::rule_files(&next) != policy::rule_files(spec) {
        write_rules(&guard.directory, &next, s.o.require_privileged)?;
        apply_scoped_dns(&next, s.o.require_privileged)?;
    }
    let config = policy::transport_config(&next, &guard.ports);
    s.child = Some(launch(s, &guard.directory, &s.o.log(), &config)?);
    s.running = Some(canonical);
    s.route_generation += 1;
    *spec = next;
    Ok(())
}

fn run_workers(
    s: &mut Supervisor,
    guard: &mut Guard,
    user_directory: &Path,
    mut spec: runtime::TunnelSpec,
) -> Result<()> {
    let scope = policy::scope(user_directory);
    let (tx, rx) = mpsc::channel::<(u64, bool)>();
    let mut probing = false;
    let mut verified = false;
    let mut seen = None;
    let mut next_attempt = Instant::now();
    let mut last_state = "";

    while policy::enabled(user_directory)? && !INTERRUPTED.load(Ordering::SeqCst) {
        ensure!(
            guard.child.try_wait()?.is_none(),
            "The rule protection process exited."
        );
        let incoming_id = request_id(s);
        let replaced = incoming_id.is_some() && incoming_id != s.o.connection_id;
        if replaced {
            s.o.connection_id = incoming_id;
            last_state = "";
        }
        let modified = mtime(&s.o.client_config);
        let stop = s.stop_reason();
        let dead = s
            .child
            .as_mut()
            .is_some_and(|child| !matches!(child.try_wait(), Ok(None)));
        let changed = s.child.is_some() && modified != seen;
        #[cfg(target_os = "macos")]
        let dns_lost = s
            .dns_guard
            .as_mut()
            .is_some_and(|guard| guard.check().is_err());
        #[cfg(not(target_os = "macos"))]
        let dns_lost = false;
        if replaced || dead || changed || dns_lost || (stop.is_some() && s.child.is_some()) {
            guard.stop_worker(s);
            s.route_generation += 1;
            verified = false;
            next_attempt = Instant::now();
        }

        if let Some(reason) = stop {
            if last_state != "stopped" && publish(s, &scope, "stopped", false, &reason).is_ok() {
                last_state = "stopped";
            }
        } else {
            if s.child.is_none() && Instant::now() >= next_attempt {
                match start_worker(s, guard, &mut spec) {
                    Ok(()) => {
                        seen = modified;
                        last_state = "";
                    }
                    Err(error) => {
                        next_attempt = Instant::now() + RETRY;
                        let _ = publish(s, &scope, "starting", false, &format!("{error:#}"));
                        last_state = "starting";
                    }
                }
            }

            if s.child.is_some() && !probing && Instant::now() >= next_attempt {
                probing = true;
                let generation = s.route_generation;
                let tx = tx.clone();
                let binary = s.o.singbox.clone();
                let config = guard.ports.probe();
                thread::spawn(move || {
                    let okay = probe::fetch_text(
                        &binary,
                        &config,
                        policy::TRANSPORT,
                        probe::TRACE_URL,
                        PROBE_TIMEOUT,
                    )
                    .is_some_and(|text| probe::trace_ipv4(&text, "aifree.sg").is_some());
                    let _ = tx.send((generation, okay));
                });
            }

            if s.child.is_some() {
                let (state, detail) = if verified {
                    ("ready", "")
                } else {
                    ("verifying", "Rule protection is verifying the exit.")
                };
                // The visitor uses the running generation to establish XTCP, even during verification.
                // A transient status file error does not disarm enforcement.
                if last_state != state && publish(s, &scope, "running", verified, detail).is_ok() {
                    last_state = state;
                }
            }
        }

        if let Ok((generation, success)) = rx.try_recv() {
            probing = false;
            next_attempt = Instant::now() + RETRY;
            if generation == s.route_generation && s.child.is_some() && s.stop_reason().is_none() {
                if success {
                    if !verified {
                        match guard.resume(s, &spec) {
                            Ok(()) => verified = true,
                            Err(error) => {
                                guard.stop_worker(s);
                                let _ =
                                    publish(s, &scope, "starting", false, &format!("{error:#}"));
                                last_state = "starting";
                            }
                        }
                    }
                    if verified {
                        next_attempt = Instant::now() + HEALTH_INTERVAL;
                    }
                } else if verified {
                    if guard.ports.route(false).is_err() {
                        guard.stop_worker(s);
                        let _ = publish(
                            s,
                            &scope,
                            "starting",
                            false,
                            "The rule protection control socket is unavailable.",
                        );
                        last_state = "starting";
                    }
                    clear_exit_dns(s);
                    verified = false;
                }
            }
        }
        thread::sleep(s.o.poll);
    }
    Ok(())
}
