//! Pending-approval watcher: tells the operator when the queue grows.
//!
//! The CLI prints the notice, because this crate writes nothing to the terminal.
//! Notice and toast carry only the count, never a URL, address, amount or nonce.
//!
//! Only a tick with a higher count than the tick before reports. An arrival in
//! the same interval as a resolution therefore goes unnoticed.

use std::sync::Arc;
use std::time::{Duration, Instant};

use stellar_agent_core::approval::{
    DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF, PendingApprovalView, open_with_retry,
};
use stellar_agent_core::timefmt;
use tokio::sync::{mpsc::UnboundedSender, oneshot};
use tokio::task::JoinHandle;

use crate::decision::{DecisionContext, split_snapshot};

const WATCH_INTERVAL: Duration = Duration::from_millis(500);

/// Shortest time between two toasts, however often the count grows.
const TOAST_MIN_INTERVAL: Duration = Duration::from_secs(30);

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn toast_text(count: usize) -> String {
    let noun = if count == 1 { "approval" } else { "approvals" };
    format!("{count} {noun} pending")
}

/// The `osascript` command for a toast on macOS.
///
/// The count is an argument of the AppleScript, so no value ever becomes script
/// source.
#[must_use]
#[cfg(any(target_os = "macos", test))]
fn build_osascript_argv(count: usize) -> Vec<String> {
    vec![
        "osascript".to_owned(),
        "-e".to_owned(),
        "on run argv".to_owned(),
        "-e".to_owned(),
        "display notification (item 1 of argv)".to_owned(),
        "-e".to_owned(),
        "end run".to_owned(),
        "--".to_owned(),
        toast_text(count),
    ]
}

#[must_use]
#[cfg(any(target_os = "linux", test))]
fn build_notify_send_argv(count: usize) -> Vec<String> {
    vec![
        "notify-send".to_owned(),
        "Stellar Agent Wallet".to_owned(),
        toast_text(count),
    ]
}

/// `None` on a platform without a known notifier.
#[must_use]
fn os_toast_argv(count: usize) -> Option<Vec<String>> {
    #[cfg(target_os = "macos")]
    {
        Some(build_osascript_argv(count))
    }
    #[cfg(target_os = "linux")]
    {
        Some(build_notify_send_argv(count))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = count;
        None
    }
}

/// Shows a toast and ignores any failure, such as a missing notifier.
///
/// It runs on its own thread, because `output()` waits for the child. That wait
/// also leaves no zombie process.
fn fire_toast(argv: Vec<String>) {
    if argv.is_empty() {
        return;
    }
    std::thread::spawn(move || {
        let program = &argv[0];
        let rest = &argv[1..];
        let _ = std::process::Command::new(program).args(rest).output();
    });
}

fn pending_count(views: &[PendingApprovalView]) -> usize {
    views.iter().filter(|view| view.awaits_decision()).count()
}

/// Starts the watcher with the toast of the platform.
///
/// It runs until `shutdown_rx` resolves, which a dropped sender also causes.
pub(crate) fn spawn_watcher(
    ctx: Arc<DecisionContext>,
    notify_enabled: bool,
    on_pending_count_changed: UnboundedSender<usize>,
    shutdown_rx: oneshot::Receiver<()>,
) -> JoinHandle<()> {
    spawn_watcher_with_toast(
        ctx,
        notify_enabled,
        fire_toast,
        on_pending_count_changed,
        shutdown_rx,
    )
}

/// [`spawn_watcher`] with a replaceable toast, so a test starts no child process.
///
/// A child process that starts while an approval store is open does not extend
/// the store's lock: the store unlocks its file when it is dropped.
fn spawn_watcher_with_toast<F>(
    ctx: Arc<DecisionContext>,
    notify_enabled: bool,
    toast: F,
    on_pending_count_changed: UnboundedSender<usize>,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> JoinHandle<()>
where
    F: Fn(Vec<String>) + Send + 'static,
{
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(WATCH_INTERVAL);
        // The first tick waits one interval, because the owner's first page
        // opens the store when the inbox starts.
        interval.reset();
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut prev: usize = 0;
        let mut last_toast_at: Option<Instant> = None;

        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                _ = interval.tick() => {
                    let store = match open_with_retry(
                        &ctx.store_path,
                        DEFAULT_RETRY_ATTEMPTS,
                        DEFAULT_RETRY_BACKOFF,
                    ) {
                        Ok(s) => s,
                        Err(e) => {
                            // A busy store or an I/O error skips this tick. The
                            // kept count lets the next tick still report the
                            // increase.
                            tracing::debug!(error = %e, "watcher: store open skipped this tick");
                            continue;
                        }
                    };
                    let now_ms = match timefmt::now_unix_ms() {
                        Ok(n) => n,
                        Err(e) => {
                            tracing::debug!(error = %e, "watcher: clock read failed; skip tick");
                            continue;
                        }
                    };
                    let views = store.snapshot(now_ms);
                    drop(store);

                    // Only a rise in the pending store warrants a spending-window read.
                    let count = pending_count(&views);
                    let increased = count > prev;
                    prev = count;
                    if increased {
                        let (pending, _) = split_snapshot(Some(&ctx), views, false);
                        let new_count = pending.len();
                        if new_count == 0 {
                            continue;
                        }
                        let _ = on_pending_count_changed.send(new_count);
                        if notify_enabled && toast_due(last_toast_at) {
                            if let Some(argv) = os_toast_argv(new_count) {
                                toast(argv);
                            }
                            last_toast_at = Some(Instant::now());
                        }
                    }
                }
            }
        }
    })
}

fn toast_due(last_toast_at: Option<Instant>) -> bool {
    match last_toast_at {
        None => true,
        Some(t) => t.elapsed() >= TOAST_MIN_INTERVAL,
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]
    use super::*;
    use crate::tests::{RecordingConsent, context_for};

    /// Returns `true` if `s` contains a substring shaped like a Stellar
    /// G-address (`G` followed by 55 base32 chars).
    fn contains_g_address(s: &str) -> bool {
        let bytes = s.as_bytes();
        for i in 0..bytes.len() {
            if bytes[i] != b'G' {
                continue;
            }
            if i + 56 > bytes.len() {
                continue;
            }
            let tail = &s[i + 1..i + 56];
            if tail
                .chars()
                .all(|c| c.is_ascii_uppercase() || ('2'..='7').contains(&c))
            {
                return true;
            }
        }
        false
    }

    #[test]
    fn osascript_argv_is_count_only_and_leak_free() {
        let argv = build_osascript_argv(3);
        assert_eq!(argv[0], "osascript");
        assert_eq!(argv.len(), 9);
        assert_eq!(argv.last().unwrap(), "3 approvals pending");
        let joined = argv.join(" ");
        assert!(joined.contains('3'));
        assert!(!joined.contains("http"));
        assert!(!contains_g_address(&joined));
        // The AppleScript source must not interpolate the count directly.
        assert!(argv.contains(&"display notification (item 1 of argv)".to_owned()));
    }

    #[test]
    fn notify_send_argv_is_count_only_and_leak_free() {
        let argv = build_notify_send_argv(7);
        assert_eq!(argv[0], "notify-send");
        assert_eq!(argv.len(), 3);
        assert_eq!(argv.last().unwrap(), "7 approvals pending");
        let joined = argv.join(" ");
        assert!(joined.contains('7'));
        assert!(!joined.contains("http"));
        assert!(!contains_g_address(&joined));
    }

    #[test]
    fn g_address_detector_matches_real_shape() {
        assert!(contains_g_address(
            "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5"
        ));
        assert!(!contains_g_address("5 approvals pending"));
    }

    #[test]
    fn both_toasts_count_in_singular_and_plural() {
        for (count, text) in [(1, "1 approval pending"), (2, "2 approvals pending")] {
            assert_eq!(build_osascript_argv(count).last().unwrap(), text);
            assert_eq!(build_notify_send_argv(count).last().unwrap(), text);
        }
    }

    /// An approved, rejected or spent entry is no longer pending.
    #[test]
    fn pending_count_leaves_out_settled_entries() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        fixtures::insert_payment_per_state(&path, None);
        let store = PendingApprovalStore::open(path).unwrap();
        let views = store.snapshot(timefmt::now_unix_ms().unwrap());
        assert_eq!(views.len(), 4);
        assert_eq!(pending_count(&views), 1);
    }

    #[test]
    fn toast_due_respects_interval() {
        assert!(toast_due(None));
        assert!(!toast_due(Some(Instant::now())));
    }

    // ── spawn_watcher: end-to-end tick lifecycle ────────────────────────────
    //
    // The wall-time tests allow several intervals for each assertion.

    use std::time::Duration as StdDuration;
    use stellar_agent_core::approval::{
        DEFAULT_TTL_MS, PendingApproval, PendingApprovalStore, fixtures,
        process_uid_for_attestation,
    };
    use tempfile::TempDir;

    const SOURCE_G: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
    const DEST_G: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";

    fn uid() -> String {
        process_uid_for_attestation().expect("uid on test host")
    }

    fn payment_entry() -> PendingApproval {
        fixtures::payment_pending(
            SOURCE_G,
            DEST_G,
            "XLM",
            1_000,
            None,
            100,
            1,
            uid(),
            DEFAULT_TTL_MS,
        )
    }

    fn insert_entry(path: &std::path::Path) -> String {
        let mut store = PendingApprovalStore::open(path.to_path_buf()).unwrap();
        let entry = payment_entry();
        let nonce = entry.approval_nonce.clone();
        store
            .insert(entry, stellar_agent_core::timefmt::now_unix_ms().unwrap())
            .unwrap();
        nonce
    }

    /// A pending-count increase (1, then 2) is reported on the channel; a
    /// subsequent decrease (reject back down to 1) reports nothing further;
    /// a later increase (back to 2) reports again. Shutdown then joins
    /// cleanly.
    ///
    /// With notifications disabled, none of the increases reaches the toast
    /// sink.
    #[tokio::test]
    #[serial_test::serial]
    async fn spawn_watcher_reports_increases_and_stays_silent_on_decrease() {
        let dir = TempDir::new().unwrap();
        let ctx = Arc::new(context_for(&dir));
        let path = ctx.store_path.clone();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
        let (toast_tx, toast_rx) = std::sync::mpsc::channel::<Vec<String>>();
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let handle = spawn_watcher_with_toast(
            ctx,
            false,
            move |argv| {
                let _ = toast_tx.send(argv);
            },
            tx,
            shutdown_rx,
        );

        insert_entry(&path);
        let first = tokio::time::timeout(StdDuration::from_secs(3), rx.recv())
            .await
            .expect("a count-increase notice must arrive")
            .expect("channel must not close early");
        assert_eq!(first, 1);

        let second_nonce = insert_entry(&path);
        let second = tokio::time::timeout(StdDuration::from_secs(3), rx.recv())
            .await
            .expect("a second count-increase notice must arrive")
            .expect("channel must not close early");
        assert_eq!(second, 2);

        // Reject one entry: the pending count drops back to 1. A decrease
        // must never produce a channel message.
        {
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            store
                .reject(
                    &second_nonce,
                    stellar_agent_core::timefmt::now_unix_ms().unwrap(),
                    DEFAULT_TTL_MS,
                )
                .unwrap();
        }
        let silence = tokio::time::timeout(StdDuration::from_millis(1_300), rx.recv()).await;
        assert!(
            silence.is_err(),
            "a count decrease must not send a notice, got: {silence:?}"
        );

        // A later increase (back to 2) reports again — the watcher did not
        // get stuck after the silent tick.
        insert_entry(&path);
        let third = tokio::time::timeout(StdDuration::from_secs(3), rx.recv())
            .await
            .expect("a count-increase notice must arrive after the quiet tick")
            .expect("channel must not close early");
        assert_eq!(third, 2);

        let _ = shutdown_tx.send(());
        tokio::time::timeout(StdDuration::from_secs(3), handle)
            .await
            .expect("watcher task must join within the timeout")
            .expect("watcher task must not panic");
        let toasts: Vec<Vec<String>> = toast_rx.try_iter().collect();
        assert!(
            toasts.is_empty(),
            "notify disabled must not fire a toast, got: {toasts:?}"
        );
    }

    /// The watcher leaves the store to the owner's first page: it opens the
    /// store only after one interval, and then reports the pending count.
    #[tokio::test(start_paused = true)]
    #[serial_test::serial]
    async fn spawn_watcher_opens_the_store_after_the_first_interval() {
        let dir = TempDir::new().unwrap();
        let ctx = Arc::new(context_for(&dir));
        let path = ctx.store_path.clone();
        insert_entry(&path);
        // Every open creates the lock file again.
        let lock = dir.path().join("default.toml.lock");
        std::fs::remove_file(&lock).unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
        let (_shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let _watcher = spawn_watcher(ctx, false, tx, shutdown_rx);

        // A sleep on the paused clock lets the watcher start and moves the time
        // from timer to timer, so a tick that is due runs before the sleep ends.
        // The literal times fail the test when `WATCH_INTERVAL` gets shorter.
        tokio::time::sleep(StdDuration::from_millis(499)).await;
        assert!(!lock.exists(), "the store stays closed at first");
        assert!(rx.try_recv().is_err(), "no notice before the first tick");

        tokio::time::sleep(StdDuration::from_millis(2)).await;
        assert!(lock.exists(), "the tick opened the store");
        assert_eq!(rx.try_recv(), Ok(1));
    }

    /// A `WriterLocked` tick is skipped silently (no panic, no notice); once
    /// the lock is released the next tick observes the change normally.
    #[tokio::test]
    #[serial_test::serial]
    async fn spawn_watcher_skips_locked_tick_and_recovers() {
        let dir = TempDir::new().unwrap();
        let ctx = Arc::new(context_for(&dir));
        let path = ctx.store_path.clone();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let handle = spawn_watcher(ctx, false, tx, shutdown_rx);

        // Hold the store open across at least one tick.
        let holder_path = path.clone();
        let (acquired_tx, acquired_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let _store = PendingApprovalStore::open(holder_path).unwrap();
            acquired_tx.send(()).unwrap();
            std::thread::sleep(StdDuration::from_millis(700));
        });
        acquired_rx.recv().unwrap();
        holder.join().unwrap();

        // Now that the lock is released, an insert must be observed normally.
        insert_entry(&path);
        let count = tokio::time::timeout(StdDuration::from_secs(3), rx.recv())
            .await
            .expect("watcher must recover after a skipped tick")
            .expect("channel must not close early");
        assert_eq!(count, 1);

        let _ = shutdown_tx.send(());
        tokio::time::timeout(StdDuration::from_secs(3), handle)
            .await
            .expect("watcher task must join within the timeout")
            .expect("watcher task must not panic");
    }

    /// The pending store can contain requests already settled in the window.
    /// Check both notification sinks, including when that window is unavailable.
    #[tokio::test(start_paused = true)]
    #[serial_test::serial]
    async fn spawn_watcher_with_notify_enabled_hands_the_platform_argv_to_the_toast() {
        for (marked, unavailable, expected) in
            [(1, false, Some(1)), (2, false, None), (2, true, Some(2))]
        {
            let dir = TempDir::new().unwrap();
            let ctx = context_for(&dir);
            let nonces = [insert_entry(&ctx.store_path), insert_entry(&ctx.store_path)];
            let consent = Arc::new(RecordingConsent {
                inbox_path: Some(ctx.store_path.clone()),
                revoked_nonces: nonces.into_iter().take(marked).collect(),
                origin_unavailable: unavailable.into(),
                ..Default::default()
            });
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let (toast_tx, toast_rx) = std::sync::mpsc::channel();
            let (shutdown_tx, shutdown_rx) = oneshot::channel();
            let handle = spawn_watcher_with_toast(
                Arc::new(ctx.with_consent_recording(consent.clone())),
                true,
                move |argv| toast_tx.send(argv).unwrap(),
                tx,
                shutdown_rx,
            );
            // Stop between ticks so shutdown cannot race the second tick.
            tokio::time::sleep(WATCH_INTERVAL * 2 + WATCH_INTERVAL / 2).await;
            shutdown_tx.send(()).unwrap();
            handle.await.unwrap();
            assert_eq!(
                consent
                    .mark_inbox_calls
                    .load(std::sync::atomic::Ordering::SeqCst),
                1,
                "an unchanged pending count must not trigger another window read"
            );
            assert_eq!(
                rx.recv().await,
                expected,
                "marked={marked}, unavailable={unavailable}"
            );
            assert_eq!(rx.recv().await, None);
            assert!(toast_rx.into_iter().eq(expected.and_then(os_toast_argv)));
        }
    }
}
