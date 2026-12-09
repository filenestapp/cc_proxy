//! Keep physical-interface DNS fallback blocked while the supervisor owns the tunnel.
use anyhow::{bail, ensure, Context, Result};
use std::ffi::CString;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};

pub struct Guard {
    child: Child,
    pub interface: String,
}

pub(crate) fn available_tunnel_name() -> Result<String> {
    for index in 8..256 {
        let name = format!("utun{index}");
        let c_name = CString::new(name.as_str())?;
        if unsafe { libc::if_nametoindex(c_name.as_ptr()) } == 0 {
            return Ok(name);
        }
    }
    bail!("no available utun interface for exit DNS")
}

impl Guard {
    pub fn for_tunnel() -> Result<Self> {
        Self::install(&available_tunnel_name()?)
    }

    pub fn install(interface: &str) -> Result<Self> {
        ensure!(interface == "lo0" || interface.strip_prefix("utun").is_some_and(|n| n.parse::<u8>().is_ok()),
            "invalid exit DNS interface");
        let mut child = Command::new("/bin/sh")
            .args(["-c", include_str!("macos_dns_guard.sh"), "aifree-dns", interface])
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        let mut ready = String::new();
        BufReader::new(child.stdout.take().context("missing guard output")?).read_line(&mut ready)?;
        if ready.trim() != "ready" {
            let output = child.wait_with_output()?;
            bail!("could not protect DNS on physical interfaces: {}", String::from_utf8_lossy(&output.stderr).trim());
        }
        Ok(Self { child, interface: interface.to_owned() })
    }

    pub fn check(&mut self) -> Result<()> {
        ensure!(self.child.try_wait()?.is_none(), "the macOS DNS guard exited");
        Ok(())
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
    }
}
