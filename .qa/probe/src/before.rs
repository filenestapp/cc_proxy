
use rustls::pki_types::{pem::PemObject,CertificateDer,ServerName};
use std::fs;
use std::io::{self,Read,Write};
use std::net::{SocketAddr,TcpStream,ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::{AtomicBool,Ordering};
use std::sync::{mpsc,Arc};
use std::time::{Duration,Instant};
const DEADLINE: Duration = Duration::from_secs(5);
mod visitor {
    pub struct RelayTarget {
        pub server_addr: String, pub server_port: u16, pub tls_server_name: String,
    }
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid probe response")
}
fn remaining(end: Instant) -> io::Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|v| !v.is_zero())
        .ok_or(io::ErrorKind::TimedOut.into())
}

// The system resolver may block past a socket deadline. Keep at most one
// outstanding lookup per destination role if the OS resolver stops responding.
fn resolve(host: &str, end: Instant, busy: &'static AtomicBool) -> io::Result<Vec<SocketAddr>> {
    if let Ok(address) = host.parse() {
        return Ok(vec![address]);
    }
    if busy.swap(true, Ordering::AcqRel) {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let host = host.to_owned();
    let (send, receive) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let result = host.to_socket_addrs().map(|addresses| addresses.take(16).collect());
        busy.store(false, Ordering::Release);
        let _ = send.send(result);
    });
    receive
        .recv_timeout(remaining(end)?)
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

// Time TCP connection establishment, then verify TLS on that socket before
// accepting the sample. DNS and TLS negotiation have separate setup costs.
fn ingress_rtt(line: &visitor::RelayTarget, ca: &Path) -> io::Result<Duration> {
    let end = Instant::now() + DEADLINE;
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&fs::read(ca)?) {
        roots.add(cert.map_err(|_| invalid())?).map_err(|_| invalid())?;
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| invalid())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = ServerName::try_from(line.tls_server_name.clone()).map_err(|_| invalid())?;
    let mut error = io::ErrorKind::NotConnected.into();
    static RESOLVING: AtomicBool = AtomicBool::new(false);
    for addr in resolve(&format!("{}:{}", line.server_addr, line.server_port), end, &RESOLVING)? {
        let budget = remaining(end)?;
        let start = Instant::now();
        let mut socket = match TcpStream::connect_timeout(&addr, budget) {
            Ok(s) => s,
            Err(e) => {
                error = e;
                continue;
            }
        };
        let connected_in = start.elapsed();
        socket.set_write_timeout(Some(remaining(end)?))?;
        // frps accepts its explicit TLS discriminator before a normal TLS handshake.
        let mut tls = rustls::ClientConnection::new(config.into(), server).map_err(|_| invalid())?;
        let mut hello = vec![0x17];
        tls.write_tls(&mut hello)?;
        socket.write_all(&hello)?;
        while tls.is_handshaking() {
            socket.set_read_timeout(Some(remaining(end)?))?;
            socket.set_write_timeout(Some(remaining(end)?))?;
            tls.complete_io(&mut socket)?;
        }
        remaining(end)?;
        return Ok(connected_in);
    }
    Err(error)
}


pub fn sample(host:String, port:u16, name:String, ca:&Path)->io::Result<Duration>{
    ingress_rtt(&visitor::RelayTarget{server_addr:host,server_port:port,tls_server_name:name},ca)
}
