//! Runs a call that holds its thread, such as a key-store read or a USB
//! request, on the runtime's blocking pool.

use stellar_agent_core::error::{InternalError, WalletError};
use tokio::task::JoinError;

/// Runs `work` on the blocking pool, so the calling worker stays free for
/// other tasks and timers.
///
/// Dropping the returned future does not stop `work`: it runs to its end and
/// its result is dropped.
///
/// # Errors
///
/// [`InternalError::UnexpectedState`] naming `task` when `work` panics or the
/// runtime shuts down before it starts.
pub(crate) async fn run_blocking<T: Send + 'static>(
    task: &'static str,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, WalletError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| task_error(task, &error))
}

/// Names the task and how it ended. The panic payload stays out of the text,
/// because it can carry raw text of the key store.
fn task_error(task: &'static str, error: &JoinError) -> WalletError {
    let end = if error.is_panic() {
        "panicked"
    } else {
        "was cancelled"
    };
    WalletError::Internal(InternalError::UnexpectedState {
        detail: format!("the {task} task {end}"),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, reason = "test-only")]

    use std::future::Future;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::Duration;

    use stellar_agent_core::profile::schema::KeyringEntryRef;
    use stellar_agent_test_support::keyring_mock::{self, ReadHook};

    use super::*;

    /// How long a read waits for the second task. Only a read that holds the
    /// worker reaches it, because that task then never runs.
    const RELEASE_WAIT: Duration = Duration::from_secs(2);

    /// A mock key store whose read at one place waits, as for a password, until
    /// another task of the runtime releases it.
    pub(crate) struct WaitingRead {
        entered: Arc<tokio::sync::Notify>,
        release: mpsc::Sender<()>,
        released: Arc<AtomicBool>,
    }

    impl WaitingRead {
        /// Installs a fresh store. `run` opens the wait, so fixture writes and
        /// their reads come before it.
        pub(crate) fn install(place: &KeyringEntryRef) -> Self {
            let (release, wait) = mpsc::channel();
            let wait = Mutex::new(wait);
            let entered = Arc::new(tokio::sync::Notify::new());
            let released = Arc::new(AtomicBool::new(false));
            let (entered_hook, released_hook) = (Arc::clone(&entered), Arc::clone(&released));
            keyring_mock::install_with_read_hooks(vec![ReadHook::new(
                &place.service,
                &place.account,
                Arc::new(move || {
                    entered_hook.notify_one();
                    if !released_hook.load(Ordering::SeqCst) {
                        let answer = wait.lock().unwrap().recv_timeout(RELEASE_WAIT);
                        released_hook.store(answer.is_ok(), Ordering::SeqCst);
                    }
                }),
            )])
            .unwrap();
            Self {
                entered,
                release,
                released,
            }
        }

        /// Runs `reader` beside a second task that releases the read, and
        /// requires that the second task ran while the read waited.
        pub(crate) async fn run<T>(self, reader: impl Future<Output = T>) -> T {
            let (entered, release) = (self.entered, self.release);
            tokio::spawn(async move {
                entered.notified().await;
                let _ = release.send(());
            });
            let output = reader.await;
            assert!(
                self.released.load(Ordering::SeqCst),
                "a second task runs while the key store waits"
            );
            output
        }
    }

    #[tokio::test]
    async fn a_panicked_task_is_an_error_without_the_panic_text() {
        let error = run_blocking("probe", || -> () { panic!("raw-store-text") })
            .await
            .unwrap_err();
        assert_eq!(error.code(), "internal.unexpected_state");
        assert!(error.to_string().contains("the probe task panicked"));
        assert!(!error.to_string().contains("raw-store-text"));
    }
}
