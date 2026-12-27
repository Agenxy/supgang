//! A pool of session tasks whose completions wake the service loop.
//!
//! The loop otherwise sleeps for up to a second between turns. Both ends of
//! a new or replaced connection must act on it, so an end that waits that
//! long leaves the pair on different connections meanwhile: a tunnel opened
//! then starts on the connection about to be retired.

use tokio::task::{AbortHandle, Id, JoinError, JoinSet};

use super::{ReplacementResult, SessionTasks};

pub(in crate::service) struct Finishing<T> {
    tasks: JoinSet<T>,
    /// A completion that woke the loop and is still to be taken.
    first: Option<Result<(Id, T), JoinError>>,
}

impl<T> Default for Finishing<T> {
    fn default() -> Self {
        Self {
            tasks: JoinSet::new(),
            first: None,
        }
    }
}

impl<T: Send + 'static> Finishing<T> {
    pub(super) fn spawn(&mut self, task: impl Future<Output = T> + Send + 'static) -> AbortHandle {
        self.tasks.spawn(task)
    }

    pub(super) fn try_join_next(&mut self) -> Option<Result<(Id, T), JoinError>> {
        self.first.take().or_else(|| self.tasks.try_join_next_with_id())
    }

    /// Waits until a task has finished, and keeps its result for
    /// [`Self::try_join_next`]. Dropping this future loses nothing.
    pub(super) async fn finished(&mut self) {
        if self.first.is_none() {
            match self.tasks.join_next_with_id().await {
                Some(joined) => self.first = Some(joined),
                None => std::future::pending().await,
            }
        }
    }

    pub(in crate::service) async fn shutdown(&mut self) {
        self.first = None;
        self.tasks.shutdown().await;
    }

    #[cfg(test)]
    pub(super) fn unfinished(&self) -> usize {
        self.tasks.len()
    }
}

/// Waits for `incoming`, or returns `None` as soon as a session attempt or a
/// replacement proof has finished and the loop should act on it.
pub(in crate::service) async fn incoming_or_finished<T>(
    incoming: impl Future<Output = Option<T>>,
    [first, second, third]: [&mut SessionTasks; 3],
    replacements: &mut Finishing<ReplacementResult>,
) -> Option<T> {
    tokio::select! {
        incoming = incoming => incoming,
        () = first.finished() => None,
        () = second.finished() => None,
        () = third.finished() => None,
        () = replacements.finished() => None,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::Finishing;

    #[test]
    fn a_finished_task_wakes_the_waiter_and_its_result_is_kept() -> Result<(), Box<dyn std::error::Error>> {
        crate::transport::build_runtime()?.block_on(async {
            let mut pool = Finishing::<u8>::default();
            let brief = Duration::from_millis(20);
            assert!(tokio::time::timeout(brief, pool.finished()).await.is_err());
            pool.spawn(async { 7 });
            for _ in 0..2 {
                tokio::time::timeout(Duration::from_secs(5), pool.finished()).await?;
            }
            assert_eq!(pool.try_join_next().transpose()?.map(|(_, value)| value), Some(7));
            assert!(pool.try_join_next().is_none());
            Ok(())
        })
    }
}
