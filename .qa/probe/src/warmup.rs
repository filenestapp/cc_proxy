
use crate::{remaining,windows};
use std::io::{self,Read,Write};
use std::net::{TcpListener,TcpStream};
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration,Instant};
const DEADLINE: Duration=Duration::from_secs(5);
type ProbeStream=TcpStream;
fn invalid()->io::Error { io::ErrorKind::InvalidData.into() }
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
    probe: impl FnOnce(ProbeStream, &mpsc::Sender<ProbeEvent>) -> io::Result<Duration> + Send,
) -> io::Result<Duration> {
    let config: serde_json::Value = serde_json::from_slice(&std::fs::read(client_config)?)?;
    let setup_end = Instant::now() + setup_budget;

    #[cfg(windows)]
    let scratch = tempfile::tempdir()?;
    #[cfg(windows)]
    let (mut child, connection) = windows::start(binary, config, destination, scratch.path(), setup_end)?;

    #[cfg(not(windows))]
    let mut file = tempfile::NamedTempFile::new()?;
    #[cfg(not(windows))]
    let (mut child, connection) = {
        serde_json::to_writer(file.as_file_mut(), &config)?;
        file.flush()?;
        let mut child = Command::new(binary)
            .arg("-c")
            .arg(file.path())
            .args(["tools", "connect", "--outbound", "egress", destination])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let connection = ProbeStream {
            input: child.stdin.take().expect("piped stdin"),
            output: child.stdout.take().expect("piped stdout"),
        };
        (child, connection)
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
        let result = match remaining(setup_end).and_then(wait) {
            Ok(ProbeEvent::Finished(result)) => result,
            Ok(ProbeEvent::Warm) => match wait(DEADLINE) {
                Ok(ProbeEvent::Finished(result)) => result,
                Ok(ProbeEvent::Warm) => Err(invalid()),
                Err(error) => Err(error),
            },
            Err(error) => Err(error),
        };
        let _ = child.kill();
        let _ = child.wait();
        result
    })
}


fn check(binary:&Path, budget:Duration)->io::Result<Duration>{
    let server=TcpListener::bind("127.0.0.1:0")?;
    let dest=server.local_addr()?.to_string();
    let dir=tempfile::tempdir()?;
    let path=dir.path().join("config.json");
    std::fs::write(&path,br#"{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"egress"}],"route":{"final":"egress"}}"#)?;
    std::thread::spawn(move || -> io::Result<()> {
        let (mut socket,_)=server.accept()?;
        let mut message=[0;8];
        socket.read_exact(&mut message)?;
        std::thread::sleep(Duration::from_millis(6550));
        socket.write_all(&message)?;
        socket.read_exact(&mut message)?;
        socket.write_all(&message)
    });
    via_exit(&path,"",binary,&dest,budget,|mut stream,send|{
        let mut answer=[0;8];
        stream.write_all(b"warm-up!")?;
        stream.read_exact(&mut answer)?;
        if &answer!=b"warm-up!" {return Err(invalid())}
        send.send(ProbeEvent::Warm).map_err(|_|invalid())?;
        let start=Instant::now();
        stream.write_all(b"measure!")?;
        stream.read_exact(&mut answer)?;
        if &answer!=b"measure!" {return Err(invalid())}
        Ok(start.elapsed())
    })
}
pub fn run(binary:&Path)->io::Result<()> {
    let result=check(binary,Duration::from_secs(5)).unwrap_err();
    assert_eq!(result.kind(),io::ErrorKind::TimedOut);
    let started=Instant::now();
    let elapsed=check(binary,Duration::from_secs(12))?;
    assert!(started.elapsed()>=Duration::from_secs(6));
    assert!(elapsed<Duration::from_secs(1));
    println!("Windows old setup budget timed out. The new setup budget returned a warm RTT of {:?}",elapsed);
    Ok(())
}
