
use rustls::pki_types::ServerName;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};
const DEADLINE: Duration = Duration::from_secs(5);
const HTTPS_HOST: &str = "aifree.sg";
const HTTPS_PATH: &str = "/robots.txt";
struct ConnectIo {
    input: std::process::ChildStdin,
    output: std::process::ChildStdout,
}
impl Read for ConnectIo {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.output.read(bytes)
    }
}
impl Write for ConnectIo {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.input.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.input.flush()
    }
}

enum ProbeEvent {
    Warm,
    Finished(io::Result<Duration>),
}

/// Both methods use the supervisor's active, validated outbound and reap the helper on timeout.
fn via_exit(
    client_config: &Path,
    _fingerprint: &str,
    binary: &Path,
    destination: &str,
    setup_budget: Duration,
    probe: impl FnOnce(ConnectIo, &mpsc::Sender<ProbeEvent>) -> io::Result<Duration> + Send,
) -> io::Result<Duration> {
    let config: serde_json::Value = serde_json::from_slice(&fs::read(client_config)?)?;
    let mut file = tempfile::NamedTempFile::new()?;
    serde_json::to_writer(file.as_file_mut(), &config)?;
    file.flush()?;

    let config_path = file.path().to_owned();
    let (_open_file, _temp_path) = if std::env::var_os("QA_CLOSED_TEMPFILE").is_some() {
        (None, Some(file.into_temp_path()))
    } else {
        (Some(file), None)
    };
    let mut command = Command::new(binary);
    command
        .arg("-c")
        .arg(config_path)
        .args(["tools", "connect", "--outbound", "egress", destination])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    let mut child = command.spawn()?;
    eprintln!("spawned sing-box pid {} for {}", child.id(), destination);
    let connection = ConnectIo {
        input: child.stdin.take().expect("piped stdin"),
        output: child.stdout.take().expect("piped stdout"),
    };
    std::thread::scope(|scope| {
        let (send, receive) = mpsc::channel();
        scope.spawn(move || {
            let result = probe(connection, &send);
            let _ = send.send(ProbeEvent::Finished(result));
        });
        let wait = |budget| {
            receive.recv_timeout(budget).map_err(|error| match error {
                mpsc::RecvTimeoutError::Timeout => io::Error::from(io::ErrorKind::TimedOut),
                mpsc::RecvTimeoutError::Disconnected => invalid(),
            })
        };
        let result = match wait(setup_budget) {
            Ok(ProbeEvent::Finished(result)) => result,
            Ok(ProbeEvent::Warm) => {
                eprintln!("warm response received");
                match wait(DEADLINE) {
                Ok(ProbeEvent::Finished(result)) => result,
                Ok(ProbeEvent::Warm) => Err(invalid()),
                Err(error) => Err(error),
                }
            }
            Err(error) => Err(error),
        };
        let _ = child.kill();
        let _ = child.wait();
        result
    })
}

fn head_response(reader: &mut impl io::BufRead) -> io::Result<()> {
    let mut remaining = 16 * 1024;
    let mut first = true;
    let mut line = Vec::new();
    while remaining > 0 {
        line.clear();
        let count = reader.take(remaining).read_until(b'\n', &mut line)?;
        if count == 0 || !line.ends_with(b"\r\n") {
            return Err(invalid());
        }
        remaining -= count as u64;
        if first {
            let mut words = line[..line.len() - 2].split(|byte| *byte == b' ');
            if words.next() != Some(b"HTTP/1.1".as_slice()) || words.next() != Some(b"200".as_slice()) {
                return Err(invalid());
            }
            first = false;
        } else if line == b"\r\n" {
            return Ok(());
        }
    }
    Err(invalid())
}

fn https_rtt(client_config: &Path, fingerprint: &str, binary: &Path) -> io::Result<Duration> {
    via_exit(
        client_config,
        fingerprint,
        binary,
        "aifree.sg:443",
        Duration::from_secs(8),
        |transport, send| {
            let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let mut config =
                rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                    .with_safe_default_protocol_versions()
                    .map_err(|_| invalid())?
                    .with_root_certificates(roots)
                    .with_no_client_auth();
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            let server = ServerName::try_from(HTTPS_HOST).map_err(|_| invalid())?;
            let tls = rustls::ClientConnection::new(Arc::new(config), server).map_err(|_| invalid())?;
            let mut stream = io::BufReader::new(rustls::StreamOwned::new(tls, transport));
            let request = format!("HEAD {HTTPS_PATH} HTTP/1.1\r\nHost: {HTTPS_HOST}\r\nUser-Agent: aifree/{}\r\nConnection: keep-alive\r\n\r\n", env!("CARGO_PKG_VERSION"));
            let mut round_trip = || {
                let start = Instant::now();
                stream.get_mut().write_all(request.as_bytes())?;
                stream.get_mut().flush()?;
                head_response(&mut stream)?;
                Ok(start.elapsed())
            };
            round_trip()?; // Negotiate TLS and establish HTTP keep-alive before starting the timed request.
            send.send(ProbeEvent::Warm).map_err(|_| invalid())?;
            round_trip()
        },
    )
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid probe response")
}

fn echo_probe(binary: &Path, config: &Path) -> io::Result<Duration> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?.to_string();
    let server = std::thread::spawn(move || -> io::Result<()> {
        let (mut socket, _) = listener.accept()?;
        eprintln!("local echo accepted");
        socket.set_read_timeout(Some(DEADLINE))?;
        let mut frame = [0; 32];
        for _ in 0..2 {
            socket.read_exact(&mut frame)?;
            eprintln!("local echo received a request");
            socket.write_all(&frame)?;
        }
        Ok(())
    });
    let result = via_exit(config, "", binary, &address, DEADLINE, |mut conn, send| {
        let request = [42; 32];
        let mut response = [0; 32];
        conn.write_all(&request)?;
        conn.read_exact(&mut response)?;
        assert_eq!(request, response);
        send.send(ProbeEvent::Warm).map_err(|_| invalid())?;
        let start = Instant::now();
        conn.write_all(&request)?;
        conn.read_exact(&mut response)?;
        assert_eq!(request, response);
        Ok(start.elapsed())
    });
    if result.is_ok() {
        server.join().unwrap()?;
    }
    result
}

fn main() -> io::Result<()> {
    let path = std::env::args_os().nth(1).expect("provide bundled sing-box path");
    let binary = Path::new(&path);
    let directory = tempfile::tempdir()?;
    let config = directory.path().join("fixture.json");
    fs::write(&config, br#"{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"egress"}]}"#)?;
    for closed in [false, true] {
        if closed {
            std::env::set_var("QA_CLOSED_TEMPFILE", "1");
        }
        let started = Instant::now();
        let echo = echo_probe(binary, &config);
        println!("close-config={closed} TCP echo: {echo:?}, wall={:?}", started.elapsed());
        let started = Instant::now();
        let https = https_rtt(&config, "", binary);
        println!("close-config={closed} HTTPS: {https:?}, wall={:?}", started.elapsed());
    }
    Ok(())
}
