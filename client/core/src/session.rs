//! On-disk state: the signed-in session and the files shared with the privileged supervisor.
//!
//! Layout of the state directory (default: the OS config dir + `cc-proxy`):
//!   session.json      server, proxy user, optional login username, device, token (mode 0600 on Unix)
//!   sing-box.json     current sing-box config (0600), written by the unprivileged side
//!   config.etag       ETag of sing-box.json
//!   stop              presence tells the supervisor to stop
//!   heartbeat         touched by the GUI; the supervisor stops when it goes stale
//!   frpc-visitor.toml, frp-ca.pem, frp-token, visitor.json, visitor.etag
//!                     the XTCP visitor (only when the exit host uses XTCP; see `visitor`), all 0600
//!   visitor-status.json, frpc.log, frpc.pid
//!                     written by the unprivileged visitor guard; no credentials
//!
//! The privileged supervisor only reads sing-box.json (through `runtime::accept`) and stats stop / heartbeat. Its
//! own files (validated config, working dir, log, status) live in `runtime::protected_dir()`, not here.
//! The token is a revocable device credential, not the password; the password is never stored.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub server: String,
    pub user: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_username: Option<String>,
    pub device: String,
    pub token: String,
    /// Changes with every sign-in. A network result is applied only if it belongs to the current session
    /// (review finding CC-07): a slow reply for a session that was signed out and replaced must not touch the new one.
    #[serde(default)]
    pub id: String,
}

/// Serializes session changes across the CLI and desktop app. The open file releases the lock on drop.
pub fn lock(paths: &Paths) -> Result<File> {
    named_lock(&paths.dir.join("session.lock"))
}

// Network syncs and preference changes serialize separately from sign-out and the heartbeat.
pub(crate) fn route_lock(paths: &Paths) -> Result<File> {
    named_lock(&paths.dir.join("route.lock"))
}

fn named_lock(path: &Path) -> Result<File> {
    let file = open_lock(path)?;
    file.lock().with_context(|| format!("locking {}", path.display()))?;
    Ok(file)
}

pub(crate) fn try_lock(path: &Path) -> Result<Option<File>> {
    let file = open_lock(path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(error)) => Err(error).with_context(|| format!("locking {}", path.display())),
    }
}

fn open_lock(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        if unsafe { libc::geteuid() } == 0 {
            // A legacy privileged client may be the first to open an older user's state.
            // Give a newly created lock to that user so they can take it on the next connection.
            let directory = fs::metadata(path.parent().context("lock has no state directory")?)?;
            if directory.uid() != 0 {
                match options.clone().create_new(true).open(path) {
                    Ok(file) => {
                        if unsafe { libc::fchown(file.as_raw_fd(), directory.uid(), directory.gid()) } != 0 {
                            return Err(std::io::Error::last_os_error())
                                .with_context(|| format!("setting the owner of {}", path.display()));
                        }
                        return Ok(file);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error).with_context(|| format!("opening {}", path.display())),
                }
            }
        }
    }
    let file = options.open(path).with_context(|| format!("opening {}", path.display()))?;
    anyhow::ensure!(file.metadata()?.is_file(), "{} must be a regular file", path.display());
    Ok(file)
}

/// A fresh session id (not a secret; it only has to differ between sign-ins).
pub fn new_session_id() -> String {
    let mut h = RandomState::new().build_hasher();
    h.write_u128(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
    h.write_u32(std::process::id());
    format!("{:016x}{:016x}", h.finish(), RandomState::new().build_hasher().finish())
}

#[derive(Debug, Clone)]
pub struct Paths {
    pub dir: PathBuf,
}

impl Paths {
    pub fn resolve(dir: Option<PathBuf>) -> Result<Self> {
        let dir = match dir {
            Some(d) => d,
            None => dirs::config_dir().context("no config directory on this system")?.join("cc-proxy"),
        };
        Ok(Paths { dir })
    }

    pub fn new(dir: Option<PathBuf>) -> Result<Self> {
        let paths = Self::resolve(dir)?;
        fs::create_dir_all(&paths.dir).with_context(|| format!("creating {}", paths.dir.display()))?;
        Ok(paths)
    }
    pub fn session(&self) -> PathBuf { self.dir.join("session.json") }
    pub fn config(&self) -> PathBuf { self.dir.join("sing-box.json") }
    pub fn exit_dns(&self) -> Result<bool> {
        match fs::symlink_metadata(self.dir.join("use-exit-dns")) {
            Ok(metadata) if metadata.is_file() => Ok(true),
            Ok(_) => anyhow::bail!("invalid DNS preference file"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.into()),
        }
    }
    pub fn set_exit_dns(&self, enabled: bool) -> Result<()> {
        let _connection = crate::commands::try_connection_lock(self)?
            .context("disconnect before changing DNS settings")?;
        let _guard = lock(self)?;
        if self.exit_dns()? == enabled { return Ok(()); }
        // Invalidate both conditional requests before committing the new preference.
        for path in [self.etag(), self.visitor_etag()] {
            match fs::remove_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        let path = self.dir.join("use-exit-dns");
        if enabled { write_atomic(&path, b"1", true) } else { Ok(fs::remove_file(path)?) }
    }
    pub fn rule_protection(&self) -> Result<bool> {
        crate::rule_protection::enabled(&self.dir)
    }

    pub fn set_rule_protection(&self, enabled: bool) -> Result<()> {
        anyhow::ensure!(crate::rule_protection::supported(), "Rule protection is available on macOS and Windows.");
        let _connection = crate::commands::try_connection_lock(self)?
            .context("disconnect before changing rule protection")?;
        let _session = lock(self)?;
        anyhow::ensure!(!crate::supervisor::Status::for_paths(self).is_some_and(|s| s.is_active()),
            "disconnect before changing rule protection");
        let preference = crate::rule_protection::preference(&self.dir);
        if enabled {
            write_atomic(&preference, b"1", true)
        } else {
            match fs::remove_file(preference) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error.into()),
            }
        }
    }

    pub fn etag(&self) -> PathBuf { self.dir.join("config.etag") }
    pub fn stop(&self) -> PathBuf { self.dir.join("stop") }
    pub fn heartbeat(&self) -> PathBuf { self.dir.join("heartbeat") }
    pub fn connection_id(&self) -> PathBuf { self.dir.join("connection-id") }
    pub fn visitor_toml(&self) -> PathBuf { self.dir.join("frpc-visitor.toml") }
    pub fn visitor_ca(&self) -> PathBuf { self.dir.join("frp-ca.pem") }
    pub fn visitor_token(&self) -> PathBuf { self.dir.join("frp-token") }
    pub fn visitor_info(&self) -> PathBuf { self.dir.join("visitor.json") }
    pub fn visitor_etag(&self) -> PathBuf { self.dir.join("visitor.etag") }
    pub fn visitor_status(&self) -> PathBuf { self.dir.join("visitor-status.json") }
    pub fn visitor_log(&self) -> PathBuf { self.dir.join("frpc.log") }
    pub fn visitor_pid(&self) -> PathBuf { self.dir.join("frpc.pid") }
    pub fn route_preference(&self, session: &Session) -> PathBuf {
        use sha2::{Digest, Sha256};
        let key = serde_json::to_vec(&(&session.server, &session.user, &session.device)).expect("strings serialize");
        self.dir.join(format!("route-{:x}.json", Sha256::digest(key)))
    }
}

/// Write via a temp file + rename, so readers never see half a file. `private` sets 0600 on Unix.
pub fn write_atomic(path: &Path, data: &[u8], private: bool) -> Result<()> {
    crate::fsguard::replace_file(path, data, if private { 0o600 } else { 0o644 })
}

impl Session {
    pub fn load(paths: &Paths) -> Option<Session> {
        let data = fs::read(paths.session()).ok()?;
        serde_json::from_slice(&data).ok()
    }

    /// A new session from a sign-in; gets its own id.
    pub fn new(server: String, user: String, device: String, token: String) -> Session {
        Session { server, user, login_username: None, device, token, id: new_session_id() }
    }

    /// Replace the stored session (sign-in). The config and visitor files of any previous session go with it.
    pub fn save(&self, paths: &Paths) -> Result<()> {
        let _g = lock(paths)?;
        if paths.session().exists() {
            crate::commands::stop_locked(paths)?;
        }
        self.write(paths)?;
        for p in [paths.config(), paths.etag()].into_iter().chain(crate::visitor::files(paths)) {
            let _ = fs::remove_file(p);
        }
        Ok(())
    }

    /// Save a recovered username while holding [`lock`] after checking that this session is still current.
    pub fn save_login_username_locked(&self, paths: &Paths, username: String) -> Result<()> {
        let mut updated = self.clone();
        updated.login_username = Some(username);
        updated.write(paths)
    }

    fn write(&self, paths: &Paths) -> Result<()> {
        write_atomic(&paths.session(), &serde_json::to_vec_pretty(self)?, true)
    }

    /// Forget the session and the config and visitor files derived from it.
    pub fn clear(paths: &Paths) -> Result<()> {
        let _g = lock(paths)?;
        Session::clear_locked(paths);
        Ok(())
    }

    /// [`Session::clear`] for callers already holding [`lock`].
    pub fn clear_locked(paths: &Paths) {
        for p in [paths.session(), paths.config(), paths.etag()].into_iter().chain(crate::visitor::files(paths)) {
            let _ = fs::remove_file(p);
        }
    }

    /// Whether `id` is still the stored session. Call with [`lock`] held when acting on the answer.
    pub fn is_current(paths: &Paths, id: &str) -> bool {
        Session::load(paths).map(|s| s.id == id).unwrap_or(false)
    }
}

pub fn read_etag(paths: &Paths) -> Option<String> {
    read_file_trimmed(&paths.etag())
}

/// A small text file's content without surrounding whitespace; None if missing or empty.
pub fn read_file_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}
