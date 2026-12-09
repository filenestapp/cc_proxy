//! Signed desktop update checks and safe background activation.

use serde::Serialize;
use std::fs::File;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Manager, State};
use tauri_plugin_updater::{Update, UpdaterExt};
use tokio::sync::Notify;

use crate::App;

const CHECK_EVERY: Duration = Duration::from_secs(6 * 60 * 60);
const PRESENTATION_RETRY: Duration = Duration::from_secs(5);
const CONNECTION_RETRY: Duration = Duration::from_secs(30);
const STOP_TIMEOUT: Duration = Duration::from_secs(15);
const INSTALL_GRACE: Duration = Duration::from_secs(30);
const RETRY_MIN: Duration = Duration::from_secs(60);
const RETRY_MAX: Duration = Duration::from_secs(60 * 60);

pub(crate) fn configured(config: &tauri::Config) -> bool {
    config.plugins.0.contains_key("updater")
}

#[derive(Clone, Copy, Default, Serialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
enum Transfer {
    #[default]
    Idle,
    Downloading {
        received: u64,
        total: Option<u64>,
    },
    Installing,
}

#[derive(Default)]
struct Gate {
    checking: bool,
    transfer: Transfer,
    manual: bool,
    deferred: bool,
    presented_at: Option<Instant>,
    activation_claimed: bool,
}

impl Gate {
    fn idle(&self) -> bool {
        !self.checking && matches!(self.transfer, Transfer::Idle) && !self.activation_claimed
    }

    fn can_check(&self) -> bool {
        self.idle() && !self.deferred
    }

    fn mark_presented(&mut self, now: Instant) {
        self.presented_at.get_or_insert(now);
    }

    fn activation_delay(&self, now: Instant) -> Option<Duration> {
        if self.deferred || self.manual || self.activation_claimed {
            return None;
        }
        self.presented_at
            .map(|time| INSTALL_GRACE.saturating_sub(now.saturating_duration_since(time)))
    }
}

#[derive(Default)]
struct Offer {
    gate: Gate,
    release: Option<Update>,
    package: Option<Arc<Vec<u8>>>,
    failed: bool,
}

/// Offers and verified packages are scoped to this desktop process.
#[derive(Default)]
pub(crate) struct PendingUpdate {
    offer: Mutex<Offer>,
    check_requested: Notify,
}

#[derive(Clone, Serialize)]
pub(crate) struct UpdateInfo {
    version: String,
    notes: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct UpdateState {
    update: Option<UpdateInfo>,
    failed: bool,
    deferred: bool,
    downloaded: bool,
    transfer: Transfer,
}

#[derive(Debug, PartialEq, Eq)]
enum InstallResult {
    WaitingForPresentation,
    Connected,
    ProtectionActive,
    Deferred,
    Failed,
}

enum CheckResult {
    Offer(Option<UpdateInfo>),
    Busy,
}

fn info(update: &Update) -> UpdateInfo {
    UpdateInfo {
        version: update.version.clone(),
        notes: update.body.clone(),
    }
}

impl PendingUpdate {
    fn offer(&self) -> MutexGuard<'_, Offer> {
        self.offer.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn cached(&self) -> Option<UpdateInfo> {
        self.offer().release.as_ref().map(info)
    }

    fn begin_check(&self) -> bool {
        let mut offer = self.offer();
        if !offer.gate.can_check() {
            return false;
        }
        offer.gate.checking = true;
        true
    }

    pub(crate) fn request_check(&self) {
        let offer = self.offer();
        if offer.gate.can_check() && offer.release.is_none() {
            self.check_requested.notify_one();
        }
    }

    async fn wait_for_check(&self, delay: Duration) {
        let _ = tokio::time::timeout(delay, self.check_requested.notified()).await;
    }

    fn finish_check(&self, release: Option<Update>) {
        let mut offer = self.offer();
        offer.gate.checking = false;
        if !offer.gate.deferred {
            offer.gate.presented_at = None;
            offer.release = release;
            offer.package = None;
            offer.failed = false;
        }
    }

    fn finish_failed_check(&self) {
        let mut offer = self.offer();
        offer.gate.checking = false;
        if !offer.gate.deferred {
            offer.failed = true;
        }
    }

    fn begin_download(&self) -> Result<Option<Update>, InstallResult> {
        let mut offer = self.offer();
        if offer.gate.deferred {
            return Err(InstallResult::Deferred);
        }
        if !offer.gate.idle() {
            return Err(InstallResult::WaitingForPresentation);
        }
        let release = offer.release.clone().ok_or(InstallResult::Failed)?;
        offer.gate.manual = true;
        if offer.package.is_some() {
            return Ok(None);
        }
        offer.failed = false;
        offer.gate.transfer = Transfer::Downloading {
            received: 0,
            total: None,
        };
        Ok(Some(release))
    }

    fn receive_chunk(&self, bytes: usize, length: Option<u64>) {
        if let Transfer::Downloading { received, total } = &mut self.offer().gate.transfer {
            *received = received.saturating_add(bytes as u64);
            *total = length.filter(|length| *length > 0).or(*total);
        }
    }

    fn finish_download(&self, package: Option<Vec<u8>>) {
        let mut offer = self.offer();
        offer.package = package.map(Arc::new);
        offer.gate.transfer = Transfer::Idle;
    }

    fn begin_install(
        &self,
        automatic: bool,
    ) -> Result<(Update, Option<Arc<Vec<u8>>>), InstallResult> {
        let mut offer = self.offer();
        if offer.gate.deferred {
            return Err(InstallResult::Deferred);
        }
        if !offer.gate.idle()
            || (automatic && offer.gate.activation_delay(Instant::now()) != Some(Duration::ZERO))
        {
            return Err(InstallResult::WaitingForPresentation);
        }
        let release = offer.release.clone().ok_or(InstallResult::Failed)?;
        offer.gate.manual |= !automatic;
        offer.gate.transfer = Transfer::Installing;
        Ok((release, offer.package.clone()))
    }

    fn finish_install(&self) {
        let mut offer = self.offer();
        offer.gate.transfer = Transfer::Idle;
        offer.gate.activation_claimed = false;
    }

    fn fail_offer(&self) {
        let mut offer = self.offer();
        offer.gate.transfer = Transfer::Idle;
        offer.gate.activation_claimed = false;
        offer.gate.presented_at = None;
        if !offer.gate.deferred {
            offer.release = None;
            offer.package = None;
            offer.failed = true;
        }
    }

    fn defer(&self) -> bool {
        let mut offer = self.offer();
        if offer.gate.activation_claimed
            || (offer.gate.manual && matches!(offer.gate.transfer, Transfer::Installing))
        {
            return false;
        }
        offer.gate.deferred = true;
        true
    }

    fn resume_manual_check(&self) {
        let mut offer = self.offer();
        if offer.gate.deferred {
            offer.gate.deferred = false;
            offer.gate.manual = true;
        }
    }

    fn deferred(&self) -> bool {
        self.offer().gate.deferred
    }

    fn checking(&self) -> bool {
        self.offer().gate.checking
    }

    fn activation_delay(&self) -> Option<Duration> {
        self.offer().gate.activation_delay(Instant::now())
    }

    fn claim_activation(&self) -> bool {
        let mut offer = self.offer();
        if offer.gate.deferred || offer.gate.activation_claimed {
            return false;
        }
        offer.gate.activation_claimed = true;
        true
    }

    fn state_for_frontend(&self, presented: bool) -> UpdateState {
        let mut offer = self.offer();
        let update = offer.release.as_ref().map(info);
        if presented && update.is_some() && !offer.gate.deferred {
            offer.gate.mark_presented(Instant::now());
        }
        UpdateState {
            update,
            failed: offer.failed,
            deferred: offer.gate.deferred,
            downloaded: offer.package.is_some(),
            transfer: offer.gate.transfer,
        }
    }
}

async fn check(app: &AppHandle, pending: &PendingUpdate) -> Result<CheckResult, String> {
    if !configured(app.config()) || pending.deferred() {
        return Ok(CheckResult::Offer(None));
    }
    if let Some(update) = pending.cached() {
        return Ok(CheckResult::Offer(Some(update)));
    }
    if !pending.begin_check() {
        return if pending.checking() {
            Ok(CheckResult::Busy)
        } else {
            Ok(CheckResult::Offer(pending.cached()))
        };
    }
    let result = match app.updater() {
        Ok(updater) => updater.check().await.map_err(|error| error.to_string()),
        Err(error) => Err(error.to_string()),
    };
    match result {
        Ok(update) => {
            let info = update.as_ref().map(info);
            pending.finish_check(update);
            Ok(CheckResult::Offer(info))
        }
        Err(error) => {
            pending.finish_failed_check();
            Err(error)
        }
    }
}

fn connected(app: &App) -> bool {
    app.tunnel.owns_connection()
        || app
            .current_status()
            .is_some_and(|status| status.is_active())
}

fn protecting(app: &App) -> bool {
    ccproxy_core::supervisor::Status::guarded(&app.paths).is_some()
}

async fn lock_disconnected(app: &App, disconnect: bool) -> Result<File, InstallResult> {
    if protecting(app) {
        return Err(InstallResult::ProtectionActive);
    }
    if disconnect && connected(app) {
        app.request_stop().map_err(|_| InstallResult::Failed)?;
    }
    let deadline = Instant::now() + STOP_TIMEOUT;
    loop {
        if let Some(connection) = ccproxy_core::commands::try_connection_lock(&app.paths)
            .map_err(|_| InstallResult::Failed)?
        {
            if protecting(app) {
                return Err(InstallResult::ProtectionActive);
            }
            if !connected(app) {
                return Ok(connection);
            }
        }
        if !disconnect || Instant::now() >= deadline {
            return Err(InstallResult::Connected);
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
}

async fn install(
    app_handle: &AppHandle,
    app: &App,
    pending: &PendingUpdate,
    automatic: bool,
    disconnect: bool,
) -> Result<(), InstallResult> {
    if !configured(app_handle.config()) {
        return Err(InstallResult::Failed);
    }
    if protecting(app) {
        return Err(InstallResult::ProtectionActive);
    }
    if !disconnect && connected(app) {
        return Err(InstallResult::Connected);
    }
    let (release, prepared) = pending.begin_install(automatic)?;
    let result = activate(app_handle, app, pending, release, prepared, disconnect).await;
    if matches!(&result, Err(InstallResult::Failed)) && automatic {
        pending.fail_offer();
    } else {
        pending.finish_install();
    }
    result
}

async fn activate(
    app_handle: &AppHandle,
    app: &App,
    pending: &PendingUpdate,
    release: Update,
    prepared: Option<Arc<Vec<u8>>>,
    disconnect: bool,
) -> Result<(), InstallResult> {
    let package = match prepared {
        Some(package) => package,
        None => {
            let package = Arc::new(release.download(|_, _| {}, || {}).await.map_err(|error| {
                eprintln!("Update download failed: {error}");
                InstallResult::Failed
            })?);
            pending.offer().package = Some(package.clone());
            package
        }
    };
    let _connection = lock_disconnected(app, disconnect).await?;
    let _session = ccproxy_core::session::lock(&app.paths).map_err(|_| InstallResult::Failed)?;
    if !pending.claim_activation() {
        return Err(InstallResult::Deferred);
    }
    release.install(package.as_slice()).map_err(|error| {
        eprintln!("Update installation failed: {error}");
        InstallResult::Failed
    })?;
    app_handle.restart();
}

fn next_backoff(current: Duration) -> Duration {
    current.checked_mul(2).unwrap_or(RETRY_MAX).min(RETRY_MAX)
}

/// Checks automatically, waits for the frontend to expose the offer, and activates only while
/// disconnected. Terminal failures clear the cached release and use a bounded retry delay so a
/// repaired feed is fetched again rather than repeatedly installing stale bytes.
pub(crate) fn start_automatic_updates(app_handle: AppHandle) {
    if !configured(app_handle.config()) {
        return;
    }
    tauri::async_runtime::spawn(async move {
        let mut backoff = RETRY_MIN;
        loop {
            let pending = app_handle.state::<PendingUpdate>();
            let app = app_handle.state::<std::sync::Arc<App>>();
            match check(&app_handle, &pending).await {
                Ok(CheckResult::Offer(Some(_))) => {
                    let Some(delay) = pending.activation_delay() else {
                        tokio::time::sleep(PRESENTATION_RETRY).await;
                        continue;
                    };
                    tokio::time::sleep(delay).await;
                    match install(&app_handle, &app, &pending, true, false).await {
                        Ok(()) => unreachable!("restart exits the process"),
                        Err(InstallResult::WaitingForPresentation) => {
                            tokio::time::sleep(PRESENTATION_RETRY).await
                        }
                        Err(InstallResult::Connected | InstallResult::ProtectionActive) => {
                            tokio::time::sleep(CONNECTION_RETRY).await
                        }
                        Err(InstallResult::Deferred) => tokio::time::sleep(CHECK_EVERY).await,
                        Err(InstallResult::Failed) => {
                            pending.wait_for_check(backoff).await;
                            backoff = next_backoff(backoff);
                        }
                    }
                }
                Ok(CheckResult::Offer(None)) => pending.wait_for_check(CHECK_EVERY).await,
                Ok(CheckResult::Busy) => tokio::time::sleep(PRESENTATION_RETRY).await,
                Err(error) => {
                    eprintln!("Update check failed: {error}");
                    pending.wait_for_check(backoff).await;
                    backoff = next_backoff(backoff);
                }
            }
        }
    });
}

#[tauri::command]
pub(crate) async fn check_for_update(
    app: AppHandle,
    pending: State<'_, PendingUpdate>,
    manual: Option<bool>,
) -> Result<Option<UpdateInfo>, String> {
    if manual.unwrap_or(false) {
        pending.resume_manual_check();
    }
    match check(&app, &pending).await? {
        CheckResult::Offer(update) => Ok(update),
        CheckResult::Busy => Ok(None),
    }
}

#[tauri::command]
pub(crate) fn update_state(
    window: tauri::WebviewWindow,
    pending: State<'_, PendingUpdate>,
    presented: Option<bool>,
) -> UpdateState {
    let visible = presented.unwrap_or(false)
        && window.is_visible().unwrap_or(false)
        && !window.is_minimized().unwrap_or(true);
    pending.state_for_frontend(visible)
}

#[tauri::command]
pub(crate) async fn download_update(
    app: AppHandle,
    pending: State<'_, PendingUpdate>,
) -> Result<(), String> {
    if !configured(app.config()) {
        return Err("Updates are unavailable in this build.".into());
    }
    let Some(release) = pending
        .begin_download()
        .map_err(|error| format!("{error:?}"))?
    else {
        return Ok(());
    };
    match release
        .download(|bytes, length| pending.receive_chunk(bytes, length), || {})
        .await
    {
        Ok(package) => {
            pending.finish_download(Some(package));
            Ok(())
        }
        Err(error) => {
            eprintln!("Update download failed: {error}");
            pending.finish_download(None);
            Err("DownloadFailed".into())
        }
    }
}

#[tauri::command]
pub(crate) async fn install_update(
    app_handle: AppHandle,
    app: State<'_, Arc<App>>,
    pending: State<'_, PendingUpdate>,
    disconnect: Option<bool>,
) -> Result<(), String> {
    install(
        &app_handle,
        &app,
        &pending,
        false,
        disconnect.unwrap_or(false),
    )
    .await
    .map_err(|result| format!("{result:?}"))
}

#[tauri::command]
pub(crate) fn defer_update(pending: State<'_, PendingUpdate>) -> Result<(), String> {
    pending
        .defer()
        .then_some(())
        .ok_or_else(|| "The update is already being activated.".into())
}

#[cfg(test)]
mod tests {
    use super::{
        configured, next_backoff, Gate, InstallResult, PendingUpdate, Transfer, CHECK_EVERY,
        INSTALL_GRACE, PRESENTATION_RETRY, RETRY_MAX, RETRY_MIN,
    };
    use std::time::{Duration, Instant};

    #[test]
    fn updater_activation_uses_the_embedded_configuration() {
        let mut config = tauri::Config::default();
        assert!(!configured(&config));
        config.plugins.0.insert(
            "updater".into(),
            serde_json::json!({
                "pubkey": "fixture key",
                "endpoints": ["https://downloads.example.invalid/stable.json"]
            }),
        );
        assert!(configured(&config));
    }

    #[test]
    fn gate_serializes_check_and_install() {
        let pending = PendingUpdate::default();
        assert!(pending.begin_check());
        assert!(!pending.begin_check());
        assert!(matches!(
            pending.begin_install(false),
            Err(InstallResult::WaitingForPresentation)
        ));
        pending.finish_check(None);
        assert!(pending.begin_check());
    }

    #[test]
    fn retry_backoff_is_bounded() {
        assert_eq!(next_backoff(RETRY_MIN), Duration::from_secs(120));
        assert_eq!(next_backoff(RETRY_MAX), RETRY_MAX);
    }

    #[test]
    fn reopening_wakes_the_scheduler_before_its_timer_expires() {
        let pending = PendingUpdate::default();
        tauri::async_runtime::block_on(async {
            let mut waiting = Box::pin(pending.wait_for_check(CHECK_EVERY));
            assert!(tokio::time::timeout(Duration::ZERO, &mut waiting)
                .await
                .is_err());
            pending.request_check();
            tokio::time::timeout(Duration::from_secs(1), waiting)
                .await
                .expect("the reopen request should wake the update check");
        });
    }

    #[test]
    fn reopen_requests_coalesce_and_respect_the_gate() {
        let pending = PendingUpdate::default();
        tauri::async_runtime::block_on(async {
            pending.request_check();
            pending.request_check();
            tokio::time::timeout(Duration::from_secs(1), pending.wait_for_check(CHECK_EVERY))
                .await
                .expect("an early reopen request should be retained");

            assert!(pending.begin_check());
            pending.request_check();
            pending.finish_check(None);
            assert!(
                tokio::time::timeout(Duration::ZERO, pending.wait_for_check(CHECK_EVERY))
                    .await
                    .is_err()
            );

            assert!(pending.defer());
            pending.request_check();
            assert!(
                tokio::time::timeout(Duration::ZERO, pending.wait_for_check(CHECK_EVERY))
                    .await
                    .is_err()
            );
        });
    }

    #[test]
    fn missing_offer_does_not_leave_installation_in_flight() {
        let pending = PendingUpdate::default();
        assert!(matches!(
            pending.begin_install(false),
            Err(InstallResult::Failed)
        ));
        assert!(matches!(
            pending.begin_install(false),
            Err(InstallResult::Failed)
        ));
    }

    #[test]
    fn later_blocks_manual_and_automatic_activation() {
        let pending = PendingUpdate::default();
        assert!(pending.defer());
        assert!(matches!(
            pending.begin_install(false),
            Err(InstallResult::Deferred)
        ));
        assert!(matches!(
            pending.begin_install(true),
            Err(InstallResult::Deferred)
        ));
    }

    #[test]
    fn busy_check_keeps_the_scheduler_in_the_short_retry_window() {
        let pending = PendingUpdate::default();
        assert!(pending.begin_check());
        assert!(pending.checking());
        assert_eq!(PRESENTATION_RETRY, Duration::from_secs(5));
        pending.finish_failed_check();
        assert!(!pending.checking());
    }

    #[test]
    fn activation_claim_rejects_a_late_deferral() {
        let pending = PendingUpdate::default();
        assert!(pending.claim_activation());
        assert!(!pending.defer());
    }

    #[test]
    fn a_manual_download_keeps_automatic_activation_paused() {
        let started = Instant::now();
        let mut gate = Gate::default();
        gate.mark_presented(started);
        let ready = started + INSTALL_GRACE;
        assert_eq!(gate.activation_delay(ready), Some(Duration::ZERO));

        gate.manual = true;
        assert_eq!(gate.activation_delay(ready), None);
    }

    #[test]
    fn progress_preserves_a_known_length_and_keeps_the_verified_package_after_later() {
        let pending = PendingUpdate::default();
        pending.offer().gate.transfer = Transfer::Downloading {
            received: 0,
            total: None,
        };
        pending.receive_chunk(14, None);
        pending.receive_chunk(25, Some(100));
        pending.receive_chunk(11, None);
        assert!(matches!(
            pending.state_for_frontend(true).transfer,
            Transfer::Downloading {
                received: 50,
                total: Some(100),
            }
        ));
        assert!(!pending.begin_check());

        pending.finish_download(Some(vec![1, 2, 3]));
        assert!(pending.state_for_frontend(true).downloaded);
        assert!(pending.defer());
        pending.resume_manual_check();
        let resumed = pending.state_for_frontend(true);
        assert!(resumed.downloaded);
        assert!(!resumed.deferred);
        assert!(pending.activation_delay().is_none());
    }

    #[test]
    fn presentation_grace_waits_for_the_frontend_and_is_not_reset_by_polling() {
        let mut gate = Gate::default();
        let started = Instant::now();
        let presented = started + INSTALL_GRACE + Duration::from_secs(10);

        assert_eq!(gate.activation_delay(started), None);
        assert_eq!(gate.activation_delay(presented), None);

        gate.mark_presented(presented);
        assert_eq!(gate.activation_delay(presented), Some(INSTALL_GRACE));

        let next_poll = presented + Duration::from_secs(5);
        gate.mark_presented(next_poll);
        assert_eq!(
            gate.activation_delay(next_poll),
            Some(INSTALL_GRACE - Duration::from_secs(5))
        );
        assert_eq!(
            gate.activation_delay(presented + INSTALL_GRACE),
            Some(Duration::ZERO)
        );
    }
}
