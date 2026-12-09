use crate::{App, AppMessage};
use ccproxy_core::api::{Api, SubscriptionAccess, SubscriptionCheck};
use ccproxy_core::session::{self, Session};
use std::{fs, sync::Arc, thread, time::Duration};

#[derive(Clone, Default)]
pub(crate) struct Cache {
    pub session: String,
    pub access: Option<SubscriptionAccess>,
    pub unavailable: bool,
}

fn apply(app: &App, session: &Session, access: SubscriptionAccess) -> anyhow::Result<bool> {
    let _lock = session::lock(&app.paths)?;
    if !Session::is_current(&app.paths, &session.id) {
        return Ok(false);
    }
    let mut cache = app.subscription.lock().unwrap();
    let previous = cache
        .as_ref()
        .filter(|cache| cache.session == session.id)
        .and_then(|cache| cache.access.as_ref());
    let invalidated =
        !access.allowed && previous.is_none_or(|old| old.allowed || old.epoch != access.epoch);
    let missed_revocation = previous.is_some_and(|old| old.epoch != access.epoch);
    if invalidated || missed_revocation {
        // The stop marker also cancels a Connect still fetching its configuration.
        app.tunnel.stop_locked(&app.paths)?;
        app.visitor.lock().unwrap().stop();
        let _ = fs::remove_file(app.paths.config());
        let _ = fs::remove_file(app.paths.etag());
        *app.exit_observation.lock().unwrap() = None;
    }
    *cache = Some(Cache {
        session: session.id.clone(),
        access: Some(access),
        unavailable: false,
    });
    Ok(true)
}

fn unavailable(app: &App, session: &Session, unavailable: bool) {
    let mut cache = app.subscription.lock().unwrap();
    if let Some(cache) = cache.as_mut().filter(|cache| cache.session == session.id) {
        cache.unavailable = unavailable;
    } else {
        *cache = Some(Cache {
            session: session.id.clone(),
            access: None,
            unavailable,
        });
    }
}

pub(crate) fn monitor(app: Arc<App>) {
    let mut current = String::new();
    let mut etag = None;
    loop {
        let Some(session) = Session::load(&app.paths) else {
            if !current.is_empty() {
                *app.subscription.lock().unwrap() = None;
                current.clear();
            }
            thread::sleep(Duration::from_millis(250));
            continue;
        };
        if session.id != current {
            etag = None;
            current.clone_from(&session.id);
        }
        match Api::new(&session.server)
            .and_then(|api| api.subscription_access(&session.token, etag.as_deref()))
        {
            Ok(SubscriptionCheck::Current { access, etag: next }) => {
                match apply(&app, &session, access) {
                    Ok(true) => etag = Some(next),
                    Ok(false) => {}
                    Err(error) => {
                        eprintln!("Could not apply the subscription status: {error}");
                        thread::sleep(Duration::from_millis(250));
                    }
                }
            }
            Ok(SubscriptionCheck::Unchanged) => unavailable(&app, &session, false),
            Ok(SubscriptionCheck::Unauthorized) => {
                if let Ok(_lock) = session::lock(&app.paths) {
                    if Session::is_current(&app.paths, &session.id) {
                        let _ = app.tunnel.stop_locked(&app.paths);
                        app.visitor.lock().unwrap().stop();
                        Session::clear_locked(&app.paths);
                        *app.subscription.lock().unwrap() = None;
                        app.set_message(Some(AppMessage::SessionExpiredDisconnected));
                    }
                }
            }
            Ok(SubscriptionCheck::Unsupported) | Err(_) => {
                unavailable(&app, &session, true);
                thread::sleep(Duration::from_secs(1));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ccproxy_core::session::Paths;

    fn access(allowed: bool, epoch: i64) -> SubscriptionAccess {
        SubscriptionAccess {
            plan: Some("Standard".into()),
            status: if allowed { "active" } else { "past_due" }.into(),
            period_end: None,
            cancel_at_period_end: false,
            allowed,
            reason: (!allowed).then(|| "payment_failed".into()),
            epoch,
        }
    }

    #[test]
    fn subscription_revocation_stops_the_current_session_and_keeps_account_access(
    ) -> anyhow::Result<()> {
        let scratch = tempfile::tempdir()?;
        let app = App::new(
            Paths::new(Some(scratch.path().into()))?,
            "https://example.invalid".into(),
        );
        let session = Session::new(
            "https://example.invalid".into(),
            "customer".into(),
            "device".into(),
            "fixture-token".into(),
        );
        session.save(&app.paths)?;
        fs::write(app.paths.config(), "{}")?;

        assert!(apply(&app, &session, access(true, 0))?);
        assert!(!app.paths.stop().exists());
        assert!(apply(&app, &session, access(false, 1))?);
        assert!(app.paths.stop().exists());
        assert!(!app.paths.config().exists());
        assert!(Session::is_current(&app.paths, &session.id));

        assert!(apply(&app, &session, access(true, 1))?);
        assert!(
            app.subscription
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .access
                .as_ref()
                .unwrap()
                .allowed
        );
        assert!(app.paths.stop().exists());

        let replacement = Session::new(
            "https://example.invalid".into(),
            "another-user".into(),
            "device".into(),
            "other-token".into(),
        );
        replacement.save(&app.paths)?;
        fs::remove_file(app.paths.stop())?;
        assert!(!apply(&app, &session, access(false, 2))?);
        assert!(!app.paths.stop().exists());
        Ok(())
    }
}
