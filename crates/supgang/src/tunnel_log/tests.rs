use std::time::Duration;

use super::{DIRECTORY_NAME, Direction, Event, Outcome, TunnelLog, read};
use crate::{ids::NodeId, record::ServiceName};

type Error = Box<dyn std::error::Error>;

const PEER: NodeId = NodeId::from_bytes([7; 32]);

async fn until(mut check: impl FnMut() -> bool) -> bool {
    for _ in 0..500 {
        if check() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

#[tokio::test]
async fn an_attempt_is_recorded_however_it_ends() -> Result<(), Error> {
    let temporary = crate::storage::test_tempdir()?;
    let path = temporary.path().join("state");
    drop(crate::state::initialize(&path)?);
    let log = TunnelLog::start(&path);
    let attempt = |name: &str| Ok::<_, Error>(log.attempt(PEER, Direction::Inbound, Some(ServiceName::new(name)?)));
    let mut open = attempt("ssh")?.open();
    attempt("web")?.refuse(Outcome::NotExposed);
    drop(attempt("gone")?);
    open.ended_cleanly();
    drop(open);
    // Dropped without ending cleanly: cut short.
    drop(attempt("ssh")?.open());
    log.close().await;
    let view = read(&path)?;
    let seen = view
        .records
        .iter()
        .filter_map(|record| Some((record.entry.event, record.entry.outcome?, record.entry.tunnel)))
        .collect::<Vec<_>>();
    assert_eq!(
        seen,
        [
            (Event::Opened, Outcome::Opened, Some(1)),
            (Event::Refused, Outcome::NotExposed, None),
            (Event::Refused, Outcome::Failed, None),
            (Event::Closed, Outcome::Closed, Some(1)),
            (Event::Opened, Outcome::Opened, Some(2)),
            (Event::Closed, Outcome::Failed, Some(2)),
        ]
    );
    assert_eq!(
        view.records.iter().find_map(|record| record.entry.duration_seconds),
        Some(0)
    );
    Ok(())
}

#[tokio::test]
async fn a_failing_disk_shows_in_the_health_and_events_are_kept_until_it_recovers() -> Result<(), Error> {
    let temporary = crate::storage::test_tempdir()?;
    let path = temporary.path().join("state");
    drop(crate::state::initialize(&path)?);
    // A file where the record's directory belongs fails every write.
    std::fs::write(path.join(DIRECTORY_NAME), b"")?;
    let log = TunnelLog::start(&path);
    let failing = || {
        log.health()
            .is_some_and(|health| health.state == "failing" && health.failure.is_some())
    };
    assert!(until(failing).await, "{:?}", log.health());
    log.attempt(PEER, Direction::Outbound, None).refuse(Outcome::Failed);
    std::fs::remove_file(path.join(DIRECTORY_NAME))?;
    assert!(until(|| !failing()).await, "{:?}", log.health());
    log.close().await;
    let events = read(&path)?
        .records
        .iter()
        .map(|record| record.entry.event)
        .collect::<Vec<_>>();
    assert_eq!(events, [Event::Started, Event::Refused]);
    assert_eq!(log.health().map(|health| health.lost), Some(0));
    Ok(())
}

#[test]
fn a_default_log_records_nothing_and_reports_nothing() {
    let log = TunnelLog::default();
    drop(log.attempt(PEER, Direction::Inbound, None).open());
    log.session_refused(PEER, Direction::Inbound, Outcome::Blocked);
    assert_eq!(log.health(), None);
}

/// A limit file that is not what Supgang last wrote is reported by `status`,
/// `blocked` and `doctor`, never in this record: a release that predates the
/// warning counts any line it does not know as damaged, and the record must
/// read the same after a move back to such a release.
#[tokio::test]
async fn a_changed_limit_file_adds_no_line_an_older_reader_would_count_as_damaged() -> Result<(), Error> {
    let temporary = crate::storage::test_tempdir()?;
    let path = temporary.path().join("state");
    drop(crate::state::initialize(&path)?);
    crate::settings::set_remote_signing(&path, false)?;
    let settings = path.join(crate::settings::SETTINGS_FILE_NAME);
    let text = std::fs::read_to_string(&settings)?;
    std::fs::write(&settings, text.replace("address_history = 16", "address_history = 24"))?;
    assert_eq!(crate::settings::limit_file_warnings(&path).len(), 1);
    for _ in 0..2 {
        let log = TunnelLog::start(&path);
        log.session_refused(PEER, Direction::Inbound, Outcome::Blocked);
        log.close().await;
    }
    let view = read(&path)?;
    assert_eq!(view.damaged, 0);
    let events = view.records.iter().map(|record| record.entry.event).collect::<Vec<_>>();
    assert_eq!(events, [Event::Started, Event::Refused, Event::Started, Event::Refused]);
    assert_eq!(crate::settings::limit_file_warnings(&path).len(), 1);
    Ok(())
}
