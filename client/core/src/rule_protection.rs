//! Per-device preference for desktop rule protection.
use anyhow::Result;
use std::path::Path;

#[cfg(any(target_os = "macos", target_os = "windows", test))]
mod engine;
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) use engine::{policy_config, rule_files, transport_config, Ports, TRANSPORT};

pub fn preference(dir: &Path) -> std::path::PathBuf {
    dir.join("protect-proxy-rules")
}

pub fn enabled(dir: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(preference(dir)) {
        Ok(info) if info.is_file() => Ok(true),
        Ok(_) => anyhow::bail!("Invalid rule protection preference file."),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn scope(dir: &Path) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(dir.to_string_lossy().as_bytes()))
}

pub fn supported() -> bool {
    cfg!(any(target_os = "macos", target_os = "windows"))
}

#[cfg(test)]
mod tests;
