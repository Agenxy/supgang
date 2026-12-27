use std::time::{Duration, Instant};

use super::{EVENT_BURST, Intake, MAX_NAMED_COUNTS, MAX_QUEUED, Occurrence, REPEAT_INTERVAL};
use crate::{
    ids::NodeId,
    record::ServiceName,
    tunnel_log::record::{Direction, Entry, Event, Outcome, Scope},
};

type Error = Box<dyn std::error::Error>;

/// The bound ADR 0018 states for one peer in one direction on one day.
const MAX_LINES_A_DAY: usize = 3_100;

fn asked(peer: u8, service: Option<ServiceName>) -> Occurrence {
    Occurrence {
        peer: NodeId::from_bytes([peer; 32]),
        direction: Direction::Inbound,
        scope: Scope::Tunnel,
        service,
    }
}

/// Runs simulated time, collecting due counts every minute as the writer does.
struct Clock {
    start: Instant,
    now: Instant,
}

impl Clock {
    fn new() -> Self {
        let start = Instant::now();
        Self { start, now: start }
    }

    fn at(&self) -> (Instant, u64) {
        (self.now, 1_000_000 + self.now.duration_since(self.start).as_secs())
    }

    fn pass(&mut self, time: Duration, intake: &mut Intake) -> Vec<Entry> {
        self.now += time;
        intake.collect_counts(self.now, false);
        intake.take(self.at().1).0
    }
}

fn total(entries: &[Entry]) -> u64 {
    entries.iter().map(|entry| entry.count.unwrap_or(1)).sum()
}

#[test]
fn like_refusals_are_one_line_then_one_count_an_interval() -> Result<(), Error> {
    let (mut intake, mut clock) = (Intake::default(), Clock::new());
    let what = asked(1, Some(ServiceName::new("ssh")?));
    for _ in 0..500 {
        intake.refused(clock.at(), &what, Outcome::NotExposed);
    }
    let first = clock.pass(Duration::from_secs(1), &mut intake);
    assert_eq!(
        first.iter().map(|entry| entry.event).collect::<Vec<_>>(),
        [Event::Refused]
    );
    let due = clock.pass(REPEAT_INTERVAL, &mut intake);
    let [repeated] = due.as_slice() else {
        return Err(format!("expected one count: {due:?}").into());
    };
    assert_eq!((repeated.event, repeated.count), (Event::Repeated, Some(499)));
    assert_eq!(repeated.outcome, Some(Outcome::NotExposed));
    assert_eq!(repeated.first_at, Some(1_000_000));
    // A quiet interval says nothing, and then the kind is news again.
    assert_eq!(clock.pass(REPEAT_INTERVAL, &mut intake), []);
    intake.refused(clock.at(), &what, Outcome::NotExposed);
    let later = clock.pass(Duration::from_secs(1), &mut intake);
    assert_eq!(later.first().map(|entry| entry.event), Some(Event::Refused));
    Ok(())
}

#[test]
fn a_flood_of_every_kind_stays_within_the_daily_bound_and_loses_no_count() -> Result<(), Error> {
    let (mut intake, mut clock) = (Intake::default(), Clock::new());
    let names = (0..40)
        .map(|index| ServiceName::new(format!("svc-{index}")))
        .collect::<Result<Vec<_>, _>>()?;
    let (mut happened, mut written, mut lines, mut worst) = (0_u64, 0_u64, 0_usize, 0_usize);
    for minute in 0..(3 * 24 * 60_usize) {
        for name in &names {
            let what = asked(1, Some(name.clone()));
            for outcome in [Outcome::NotExposed, Outcome::AtCapacity, Outcome::Failed] {
                intake.refused(clock.at(), &what, outcome);
                happened += 1;
            }
            let tunnel = intake.opened(clock.at(), &what);
            intake.closed(clock.at(), (&what, Outcome::Closed), tunnel, 1);
            happened += 2;
        }
        let entries = clock.pass(Duration::from_mins(1), &mut intake);
        lines += entries.len();
        written += total(&entries);
        if (minute + 1) % (24 * 60) == 0 {
            worst = worst.max(lines);
            lines = 0;
        }
    }
    assert!(worst <= MAX_LINES_A_DAY, "{worst} lines in one day");
    intake.collect_counts(clock.now, true);
    let (rest, lost) = intake.take(0);
    assert_eq!((written + total(&rest), lost), (happened, 0));
    Ok(())
}

#[test]
fn one_peers_flood_does_not_spend_anothers_budget() -> Result<(), Error> {
    let (mut intake, clock) = (Intake::default(), Clock::new());
    let ssh = Some(ServiceName::new("ssh")?);
    for _ in 0..10_000 {
        let _tunnel = intake.opened(clock.at(), &asked(1, ssh.clone()));
    }
    assert!(intake.opened(clock.at(), &asked(2, ssh)).is_some());
    let (entries, _) = intake.take(0);
    assert_eq!(entries.len(), usize::try_from(EVENT_BURST)? + 1);
    Ok(())
}

#[test]
fn names_beyond_the_bound_are_counted_without_a_name() -> Result<(), Error> {
    let (mut intake, clock) = (Intake::default(), Clock::new());
    for index in 0..1_000 {
        let what = asked(1, Some(ServiceName::new(format!("svc-{index}"))?));
        intake.refused(clock.at(), &what, Outcome::NotExposed);
    }
    intake.collect_counts(clock.now, true);
    let (entries, _) = intake.take(0);
    let counted = entries
        .iter()
        .filter(|entry| entry.event == Event::Repeated)
        .collect::<Vec<_>>();
    assert!(counted.len() <= MAX_NAMED_COUNTS + 1, "{}", counted.len());
    assert!(counted.iter().any(|entry| entry.service.is_none()));
    assert_eq!(total(&entries), 1_000);
    Ok(())
}

#[test]
fn a_full_queue_counts_what_it_drops_and_a_failed_batch_returns_first() -> Result<(), Error> {
    let mut intake = Intake::default();
    let clock = Clock::new();
    for peer in 0..=u8::MAX {
        for _ in 0..5 {
            let _tunnel = intake.opened(clock.at(), &asked(peer, None));
        }
    }
    let dropped = u64::try_from(256 * 5 - MAX_QUEUED)?;
    assert_eq!(intake.lost(), dropped);
    let (batch, lost) = intake.take(7);
    assert_eq!(lost, dropped);
    assert_eq!(
        batch.last().map(|entry| (entry.event, entry.count)),
        Some((Event::Lost, Some(dropped)))
    );
    let first = batch.first().and_then(|entry| entry.tunnel);
    let _tunnel = intake.opened(clock.at(), &asked(1, None));
    intake.restore(batch, lost);
    assert_eq!(intake.lost(), dropped + 1, "the newer event found the queue full");
    assert_eq!(intake.take(8).0.first().and_then(|entry| entry.tunnel), first);
    Ok(())
}
