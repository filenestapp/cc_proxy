use super::remaining;
use serde_json::{json, Value};
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const TAG: &str = "latency-probe";

pub(super) fn start(
    binary: &Path,
    mut config: Value,
    destination: &str,
    scratch: &Path,
    deadline: Instant,
) -> io::Result<(Child, TcpStream)> {
    let (host, port) = destination
        .rsplit_once(':')
        .and_then(|(host, port)| port.parse::<u16>().ok().map(|port| (host, port)))
        .filter(|(host, port)| !host.is_empty() && *port != 0)
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid latency destination")
        })?;
    let log = scratch.join("listener.log");
    let file = scratch.join("probe.json");
    // The bundled Windows tools connect command stalls when copying from a
    // pipe. Use a TCP listener that can forward only this probe's destination.
    config["log"] = json!({ "level": "info", "output": log });
    config["inbounds"] = json!([{
        "type": "direct",
        "tag": TAG,
        "network": "tcp",
        "listen": "127.0.0.1",
        "listen_port": 0,
        "override_address": host,
        "override_port": port,
    }]);
    fs::write(&file, serde_json::to_vec(&config)?)?;
    let mut child = Command::new(binary)
        .arg("-c")
        .arg(file)
        .arg("run")
        .creation_flags(0x08000000)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    match connect(&mut child, &log, deadline) {
        Ok(stream) => Ok((child, stream)),
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(error)
        }
    }
}

fn connect(child: &mut Child, log: &Path, deadline: Instant) -> io::Result<TcpStream> {
    loop {
        if child.try_wait()?.is_some() {
            break;
        }
        match fs::read_to_string(log) {
            Ok(output) => {
                if let Some(addr) = listener_addr(&output) {
                    let stream = TcpStream::connect_timeout(&addr, remaining(deadline)?)?;
                    if child.try_wait()?.is_none() {
                        return Ok(stream);
                    }
                    break;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        std::thread::sleep(remaining(deadline)?.min(Duration::from_millis(20)));
    }
    Err(io::Error::other(
        "latency helper exited before the probe could connect",
    ))
}

fn listener_addr(log: &str) -> Option<SocketAddr> {
    let marker = format!("inbound/direct[{TAG}]: tcp server started at ");
    log.split_inclusive('\n')
        .filter(|line| line.ends_with('\n'))
        .filter_map(|line| {
            let (_, addr) = line.split_once(&marker)?;
            addr.trim().parse::<SocketAddr>().ok()
        })
        .find(|addr| addr.ip() == Ipv4Addr::LOCALHOST && addr.port() != 0)
}

#[cfg(test)]
mod tests {
    use super::listener_addr;

    #[test]
    fn uses_only_the_latency_helpers_assigned_loopback_port() {
        let output = concat!(
            "INFO inbound/direct[other]: tcp server started at 127.0.0.1:5000\n",
            "INFO inbound/direct[latency-probe]: tcp server started at 0.0.0.0:5001\n",
            "INFO inbound/direct[latency-probe]: tcp server started at 127.0.0.1:0\n",
        );
        assert!(listener_addr(output).is_none());
        let partial = format!(
            "{output}INFO inbound/direct[latency-probe]: tcp server started at 127.0.0.1:59"
        );
        assert!(listener_addr(&partial).is_none());
        let ready = format!("{partial}203\n");
        assert_eq!(
            listener_addr(&ready),
            Some("127.0.0.1:59203".parse().unwrap())
        );
    }
}
