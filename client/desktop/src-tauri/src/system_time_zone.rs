use serde::{Deserialize, Serialize};
use std::process::Command;
use std::sync::Mutex;

static APPLYING: Mutex<()> = Mutex::new(());

#[derive(Deserialize, Serialize)]
struct TimeZone {
    id: String,
    label: String,
}

#[derive(Deserialize, Serialize)]
pub(super) struct TimeZoneSettings {
    current: String,
    choices: Vec<TimeZone>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum TimeZoneError {
    Unavailable,
    InvalidZone,
    ApplyFailed,
    Unconfirmed,
    Busy,
}

type Result<T> = std::result::Result<T, TimeZoneError>;

#[tauri::command]
pub(super) async fn get_system_time_zone() -> Result<TimeZoneSettings> {
    tauri::async_runtime::spawn_blocking(platform::settings)
        .await
        .map_err(|_| TimeZoneError::Unavailable)?
}

#[tauri::command]
pub(super) async fn apply_system_time_zone(id: String) -> Result<String> {
    tauri::async_runtime::spawn_blocking(move || {
        let _applying = APPLYING.try_lock().map_err(|_| TimeZoneError::Busy)?;
        apply(
            &platform::settings()?,
            &id,
            platform::set,
            platform::current,
        )
    })
    .await
    .map_err(|_| TimeZoneError::ApplyFailed)?
}

fn apply(
    settings: &TimeZoneSettings,
    id: &str,
    set: impl FnOnce(&str) -> Result<()>,
    read: impl FnOnce() -> Result<String>,
) -> Result<String> {
    if !settings.choices.iter().any(|zone| zone.id == id) {
        return Err(TimeZoneError::InvalidZone);
    }
    if settings.current != id {
        set(id)?;
    }
    let actual = read().map_err(|_| TimeZoneError::Unconfirmed)?;
    if actual != id {
        return Err(TimeZoneError::Unconfirmed);
    }
    Ok(actual)
}

pub(super) fn local_iana_zone() -> Option<String> {
    #[cfg(target_os = "macos")]
    if let Ok(zone) = platform::current() {
        return Some(zone);
    }
    iana_time_zone::get_timezone().ok()
}

pub(super) fn zones_differ(local: &str, exit: &str) -> bool {
    let (Ok(local), Ok(exit)) = (
        jiff::tz::TimeZone::get(local),
        jiff::tz::TimeZone::get(exit),
    ) else {
        return false;
    };
    matches!((local.primary_iana_name(), exit.primary_iana_name()), (Some(a), Some(b)) if a != b)
}

fn output(command: &mut Command, error: TimeZoneError) -> Result<String> {
    let result = command.output().map_err(|_| error)?;
    if !result.status.success() {
        return Err(error);
    }
    String::from_utf8(result.stdout)
        .map(|text| text.trim_start_matches('\u{feff}').trim().to_owned())
        .map_err(|_| error)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn iana_choices(ids: impl Iterator<Item = String>) -> Vec<TimeZone> {
    let mut choices: Vec<_> = ids
        .map(|id| TimeZone {
            label: id.replace('_', " "),
            id,
        })
        .collect();
    choices.sort_by(|left, right| left.id.cmp(&right.id));
    choices.dedup_by(|left, right| left.id == right.id);
    choices
}

#[cfg(target_os = "macos")]
mod platform {
    use super::*;
    use std::fs;

    use std::time::{Duration, Instant};

    fn zone_id(id: &str) -> &str {
        match id {
            "UTC" | "GMT" | "Etc/GMT" => "Etc/UTC",
            _ => id,
        }
    }

    fn linked_zone() -> Option<String> {
        let path = fs::read_link("/etc/localtime").ok()?;
        let (_, zone) = path.to_str()?.split_once("/zoneinfo/")?;
        (!zone.is_empty()).then(|| zone_id(zone).to_owned())
    }

    pub(super) fn current() -> Result<String> {
        linked_zone()
            .or_else(|| {
                iana_time_zone::get_timezone()
                    .ok()
                    .map(|id| zone_id(&id).to_owned())
            })
            .filter(|zone| !zone.is_empty())
            .ok_or(TimeZoneError::Unavailable)
    }

    pub(super) fn settings() -> Result<TimeZoneSettings> {
        let table = fs::read_to_string("/usr/share/zoneinfo/zone.tab")
            .map_err(|_| TimeZoneError::Unavailable)?;
        let current = current()?;
        let ids = table
            .lines()
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| line.split_ascii_whitespace().nth(2))
            .chain(["Etc/UTC", current.as_str()])
            .map(str::to_owned);
        let choices = iana_choices(ids);
        Ok(TimeZoneSettings { current, choices })
    }

    pub(super) fn set(id: &str) -> Result<()> {
        const SCRIPT: &str = r#"
on run argv
    set zone to item 1 of argv
    do shell script ("/usr/sbin/systemsetup -settimezone " & quoted form of zone) with administrator privileges
end run"#;
        // systemsetup accepts GMT for UTC and rejects both UTC and Etc/UTC.
        let system_id = if id == "Etc/UTC" { "GMT" } else { id };
        output(
            Command::new("/usr/bin/osascript").args(["-e", SCRIPT, "--", system_id]),
            TimeZoneError::ApplyFailed,
        )?;
        wait_for_zone(id, linked_zone)
    }

    // macOS replaces the symlink asynchronously. During that interval the framework
    // can still report the previous zone or fall back to GMT.
    fn wait_for_zone(id: &str, mut read: impl FnMut() -> Option<String>) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if read().as_deref() == Some(id) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(TimeZoneError::Unconfirmed);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn waits_for_localtime_to_be_replaced() {
            let mut observations = [
                Some("Asia/Tokyo".to_owned()),
                None,
                Some("Asia/Singapore".to_owned()),
            ]
            .into_iter();
            wait_for_zone("Asia/Singapore", || observations.next().unwrap()).unwrap();
        }

        #[test]
        fn mac_utc_aliases_match_the_picker() {
            for id in ["UTC", "Etc/UTC", "GMT", "Etc/GMT"] {
                assert_eq!(zone_id(id), "Etc/UTC");
            }
            assert_eq!(zone_id("Europe/London"), "Europe/London");
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;

    fn powershell(script: &str) -> Command {
        let executable =
            PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()))
                .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        let mut command = Command::new(executable);
        command.creation_flags(0x0800_0000).args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ]);
        command
    }

    pub(super) fn current() -> Result<String> {
        let zone = output(
            &mut powershell("$ErrorActionPreference = 'Stop'; (Get-TimeZone).Id"),
            TimeZoneError::Unavailable,
        )?;
        if zone.is_empty() {
            return Err(TimeZoneError::Unavailable);
        }
        Ok(zone)
    }

    pub(super) fn settings() -> Result<TimeZoneSettings> {
        const SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$choices = @(Get-TimeZone -ListAvailable | ForEach-Object {
  @{ id = $_.Id; label = $_.DisplayName }
})
@{ current = (Get-TimeZone).Id; choices = $choices } | ConvertTo-Json -Depth 3 -Compress
"#;
        let response = output(&mut powershell(SCRIPT), TimeZoneError::Unavailable)?;
        let settings: TimeZoneSettings =
            serde_json::from_str(&response).map_err(|_| TimeZoneError::Unavailable)?;
        if settings.current.is_empty() || settings.choices.is_empty() {
            return Err(TimeZoneError::Unavailable);
        }
        Ok(settings)
    }

    pub(super) fn set(id: &str) -> Result<()> {
        output(
            powershell(
                "$ErrorActionPreference = 'Stop'; Set-TimeZone -Id $env:AIFREE_SELECTED_TIME_ZONE",
            )
            .env("AIFREE_SELECTED_TIME_ZONE", id),
            TimeZoneError::ApplyFailed,
        )?;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;

    pub(super) fn current() -> Result<String> {
        let zone = output(
            Command::new("/usr/bin/timedatectl").args(["show", "--property=Timezone", "--value"]),
            TimeZoneError::Unavailable,
        )?;
        if zone.is_empty() {
            return Err(TimeZoneError::Unavailable);
        }
        Ok(zone)
    }

    pub(super) fn settings() -> Result<TimeZoneSettings> {
        let current = current()?;
        let zones = output(
            Command::new("/usr/bin/timedatectl").arg("list-timezones"),
            TimeZoneError::Unavailable,
        )?;
        let choices = iana_choices(zones.lines().map(str::to_owned));
        if choices.is_empty() {
            return Err(TimeZoneError::Unavailable);
        }
        Ok(TimeZoneSettings { current, choices })
    }

    pub(super) fn set(id: &str) -> Result<()> {
        output(
            Command::new("/usr/bin/timedatectl").args(["set-timezone", id]),
            TimeZoneError::ApplyFailed,
        )?;
        Ok(())
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
mod platform {
    use super::*;

    pub(super) fn settings() -> Result<TimeZoneSettings> {
        Err(TimeZoneError::Unavailable)
    }

    pub(super) fn current() -> Result<String> {
        Err(TimeZoneError::Unavailable)
    }

    pub(super) fn set(_: &str) -> Result<()> {
        Err(TimeZoneError::ApplyFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> TimeZoneSettings {
        TimeZoneSettings {
            current: "Asia/Shanghai".into(),
            choices: vec![TimeZone {
                id: "Asia/Singapore".into(),
                label: "Singapore".into(),
            }],
        }
    }

    #[test]
    fn rejects_a_zone_outside_the_system_list_before_setting() {
        assert_eq!(
            apply(
                &fixture(),
                "-settimezone",
                |_| unreachable!(),
                || unreachable!()
            ),
            Err(TimeZoneError::InvalidZone)
        );
    }

    #[test]
    fn reports_success_only_for_the_verified_system_zone() {
        let select = "Asia/Singapore";
        let set = |id: &str| {
            assert_eq!(id, select);
            Ok(())
        };
        assert_eq!(
            apply(&fixture(), select, set, || Ok(select.into())),
            Ok(select.into())
        );
        assert_eq!(
            apply(&fixture(), select, set, || Ok("Asia/Shanghai".into())),
            Err(TimeZoneError::Unconfirmed)
        );
    }

    #[test]
    fn compares_time_zone_identities_instead_of_abbreviations_or_offsets() {
        assert!(!zones_differ("UTC", "Etc/UTC"));
        assert!(!zones_differ("Asia/Calcutta", "Asia/Kolkata"));
        assert!(zones_differ("Asia/Shanghai", "Asia/Singapore"));
        assert!(!zones_differ("Asia/Singapore", "Not/A_Time_Zone"));
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn reads_real_system_choices_without_changing_the_host() {
        let settings = platform::settings().unwrap();
        assert!(settings.choices.len() > 20);
        assert!(settings
            .choices
            .iter()
            .any(|entry| entry.id == settings.current));
    }
}
