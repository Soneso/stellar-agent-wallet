//! Primitives for tests that assert how long the code under test waits.
//!
//! A timing test proves its bound on the span the code governs: from the
//! instant the code arms the bound to the instant it reports the end.
//!
//! - [`Stamp`] records the first instant a named boundary is reached, as the
//!   Tokio clock reads it. Under a paused clock that instant is exact.
//! - [`ClockHold`] keeps a paused Tokio clock still while the code under test
//!   does real I/O, so the clock moves only through `tokio::time::advance`.
//! - [`wait_until`] waits for observable state without moving the clock.
//! - [`drive_call`] joins the code under test with a driver that moves the
//!   clock, bounds the whole joined run in real time, and lets the driver
//!   observe through a [`Probe`] when the call is parked and when it wakes.
//! - [`drive_held_answers`] drives a call while [`AnswerHolds`] keeps chosen
//!   answers of an RPC double back until each [`HeldStep`] has moved the clock.
//! - [`wake_at`] moves the clock onto a bound and proves that the bound, and
//!   nothing before it, wakes the call.
//! - [`RpcAnswers`] counts the answers the RPC client has read, the state after
//!   which a call waits for a timer that follows an answer.

// The `expect` calls in this module are on `std::sync::Mutex::lock()` results
// and on joins of blocking tasks that cannot panic.
#![allow(clippy::expect_used)]

use std::collections::VecDeque;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use tokio::time::Instant;

use crate::log_capture::{RAW_TRANSPORT_LOG_TARGET, WarningFields, inert_dispatcher};

/// The real time [`wait_until`] waits before it reports a hang.
/// Real I/O and blocking-pool scheduling share this allowance on loaded test hosts.
pub const HANG_LIMIT: Duration = Duration::from_secs(300);

/// The first instant a boundary was reached, shared between the observer
/// that reaches it and the test that reads it.
///
/// The instant is the Tokio clock's, so a test under a paused clock reads
/// the exact virtual instant. Clones share one record.
#[derive(Clone, Debug, Default)]
pub struct Stamp(Arc<Mutex<Option<Instant>>>);

impl Stamp {
    /// Records now as the boundary's instant unless an earlier one is
    /// recorded.
    ///
    /// # Panics
    ///
    /// Panics if a thread panicked while holding the stamp's mutex.
    pub fn mark(&self) {
        self.0
            .lock()
            .expect("stamp mutex poisoned")
            .get_or_insert_with(Instant::now);
    }

    /// The recorded instant, if the boundary was reached.
    ///
    /// # Panics
    ///
    /// Panics if a thread panicked while holding the stamp's mutex.
    #[must_use]
    pub fn at(&self) -> Option<Instant> {
        *self.0.lock().expect("stamp mutex poisoned")
    }

    /// The recorded instant of `boundary`.
    ///
    /// # Panics
    ///
    /// Panics, naming `boundary`, when the boundary was never reached.
    #[must_use]
    pub fn get(&self, boundary: &str) -> Instant {
        let at = self.at();
        assert!(at.is_some(), "{boundary} was never reached");
        at.expect("the boundary was reached")
    }
}

/// Keeps a paused Tokio clock still while it lives.
///
/// A current-thread runtime advances a paused clock on its own whenever it
/// idles, including while it waits on real I/O. A running blocking task stops
/// that, so the hold runs one until it drops; `tokio::time::advance` still
/// moves the clock. Create it inside a current-thread runtime, before the
/// code under test arms a timer.
#[derive(Debug)]
pub struct ClockHold {
    release: Option<mpsc::Sender<()>>,
}

impl ClockHold {
    /// Starts holding the clock of the current runtime.
    ///
    /// # Panics
    ///
    /// Panics outside a Tokio runtime.
    #[must_use]
    pub fn new() -> Self {
        let (release, released) = mpsc::channel::<()>();
        drop(tokio::task::spawn_blocking(move || {
            let _ = released.recv();
        }));
        Self {
            release: Some(release),
        }
    }
}

impl Default for ClockHold {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ClockHold {
    fn drop(&mut self) {
        drop(self.release.take());
    }
}

/// Lets the runtime run its I/O for `real` time without moving a held clock.
///
/// # Panics
///
/// Panics outside a Tokio runtime.
pub async fn let_io_run(real: Duration) {
    tokio::task::spawn_blocking(move || std::thread::sleep(real))
        .await
        .expect("the pause task runs");
}

/// Waits until `ready` holds, letting the runtime run its I/O meanwhile and
/// leaving a held clock where it is.
///
/// # Panics
///
/// Panics, naming `what`, when `ready` does not hold within [`HANG_LIMIT`]
/// of real time. The limit only bounds a hang.
pub async fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
    let limit = std::time::Instant::now() + HANG_LIMIT;
    while !ready() {
        assert!(
            std::time::Instant::now() < limit,
            "{what} did not happen within {HANG_LIMIT:?}"
        );
        let_io_run(Duration::from_millis(2)).await;
    }
}

/// What a [`drive_call`] driver observes of the call it drives.
///
/// The call is parked when its last poll returned pending and nothing has
/// woken it since. Each wake is recorded with the Tokio instant it happened
/// at, so under a held clock a timer's wake reads the instant the clock was
/// moved onto. Clones share one record.
#[derive(Clone, Debug, Default)]
pub struct Probe(Arc<Mutex<Polls>>);

#[derive(Debug, Default)]
struct Polls {
    parked: bool,
    finished: bool,
    wakes: Vec<Instant>,
}

impl Probe {
    /// Whether the call's last poll returned pending and no wake followed.
    ///
    /// # Panics
    ///
    /// Panics if a thread panicked while holding the probe's mutex.
    #[must_use]
    pub fn parked(&self) -> bool {
        self.0.lock().expect("probe mutex poisoned").parked
    }

    /// Whether the call has completed.
    ///
    /// # Panics
    ///
    /// Panics if a thread panicked while holding the probe's mutex.
    #[must_use]
    pub fn finished(&self) -> bool {
        self.0.lock().expect("probe mutex poisoned").finished
    }

    /// The instant of every wake of the call, in order.
    ///
    /// # Panics
    ///
    /// Panics if a thread panicked while holding the probe's mutex.
    #[must_use]
    pub fn wakes(&self) -> Vec<Instant> {
        self.0.lock().expect("probe mutex poisoned").wakes.clone()
    }

    fn woke(&self) {
        let mut polls = self.0.lock().expect("probe mutex poisoned");
        polls.parked = false;
        polls.wakes.push(Instant::now());
    }

    /// Polls `call` with a waker that records its wakes here. A wake during
    /// the poll leaves the call unparked.
    fn poll<C: Future + ?Sized>(
        &self,
        call: std::pin::Pin<&mut C>,
        cx: &Context<'_>,
    ) -> Poll<C::Output> {
        let woken = self.0.lock().expect("probe mutex poisoned").wakes.len();
        let waker = Waker::from(Arc::new(ProbeWaker {
            probe: self.clone(),
            task: cx.waker().clone(),
        }));
        let poll = call.poll(&mut Context::from_waker(&waker));
        let mut polls = self.0.lock().expect("probe mutex poisoned");
        polls.parked = poll.is_pending() && polls.wakes.len() == woken;
        polls.finished = poll.is_ready();
        poll
    }
}

/// The waker a [`Probe`] polls its call with.
struct ProbeWaker {
    probe: Probe,
    task: Waker,
}

impl Wake for ProbeWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.probe.woke();
        self.task.wake_by_ref();
    }
}

/// Runs `call` to completion beside `drive`, which moves the held clock, and
/// returns the call's output.
///
/// `drive` receives the [`Probe`] of the call. The whole joined run, the
/// call and the drive together, must complete within [`HANG_LIMIT`] of real
/// time, so a deadline the clock never reaches fails the test rather than
/// leaving it pending. The real-time watchdog is a blocking task, which keeps
/// a paused clock still like [`ClockHold`].
///
/// # Panics
///
/// Panics when the joined run does not complete within [`HANG_LIMIT`] of
/// real time, and outside a Tokio runtime.
#[allow(clippy::panic, reason = "a hang of the driven call fails the test")]
pub async fn drive_call<C, D, DF>(call: C, drive: D) -> C::Output
where
    C: Future,
    D: FnOnce(Probe) -> DF,
    DF: Future<Output = ()>,
{
    let probe = Probe::default();
    let mut call = std::pin::pin!(call);
    let watched = {
        let probe = probe.clone();
        std::future::poll_fn(move |cx| probe.poll(call.as_mut(), cx))
    };
    let (cancel, cancelled) = mpsc::channel::<()>();
    // The watchdog ends early once `cancel` drops with this call.
    let watchdog = tokio::task::spawn_blocking(move || {
        matches!(
            cancelled.recv_timeout(HANG_LIMIT),
            Err(mpsc::RecvTimeoutError::Timeout)
        )
    });
    let output = tokio::select! {
        biased;
        (output, ()) = async { tokio::join!(watched, drive(probe)) } => output,
        expired = watchdog => panic!(
            "the driven call did not complete within {HANG_LIMIT:?} of real time \
             (watchdog expired: {expired:?})"
        ),
    };
    drop(cancel);
    output
}

/// Holds the answers of an RPC double until the held clock has moved.
///
/// The double calls [`Self::hold`] with the method of every request before it
/// answers. [`drive_held_answers`] scripts which answers wait and for what.
/// Clones share one script.
#[derive(Clone, Debug, Default)]
pub struct AnswerHolds(Arc<Mutex<VecDeque<HeldAnswer>>>);

/// The answer one step of [`drive_held_answers`] holds.
#[derive(Debug)]
struct HeldAnswer {
    method: &'static str,
    arrived: Arc<AtomicBool>,
    /// Ends the hold with a message, or by closing when the drive fails.
    release: mpsc::Receiver<()>,
}

impl AnswerHolds {
    /// Blocks the calling thread until the next step is released, if that step
    /// names `method`. Any other request passes at once.
    ///
    /// # Panics
    ///
    /// Panics if a thread panicked while holding the script's mutex.
    pub fn hold(&self, method: &str) {
        let next = self
            .0
            .lock()
            .expect("hold mutex poisoned")
            .pop_front_if(|next| next.method == method);
        if let Some(next) = next {
            next.arrived.store(true, Ordering::SeqCst);
            let _ = next.release.recv();
        }
    }
}

/// One request [`drive_held_answers`] waits for, and what happens before its
/// answer leaves.
#[derive(Clone, Copy)]
pub struct HeldStep<'a> {
    method: &'static str,
    time: Duration,
    action: &'a dyn Fn(),
}

impl<'a> HeldStep<'a> {
    /// Moves the held clock by `time` while the answer to `method` waits.
    #[must_use]
    pub const fn new(method: &'static str, time: Duration) -> Self {
        Self {
            method,
            time,
            action: &|| {},
        }
    }

    /// Also runs `action` on the driving thread, after the clock has moved. A
    /// clock that belongs to that thread is moved here.
    #[must_use]
    pub const fn then(self, action: &'a dyn Fn()) -> Self {
        Self { action, ..self }
    }
}

/// Runs `call` to completion and returns its output. Each step waits for a
/// request of its method, moves the held clock by its time, runs its action,
/// and then releases the answer that `holds` keeps back.
///
/// The double must answer on another thread than the caller's, as `wiremock`
/// does.
///
/// # Panics
///
/// Panics, naming `label`, when a step's request does not arrive while the call
/// runs, when the clock moved outside a step, or when the double no longer
/// waits for the release. Panics also as [`drive_call`] does.
pub async fn drive_held_answers<C: Future>(
    label: &str,
    holds: &AnswerHolds,
    steps: &[HeldStep<'_>],
    call: C,
) -> C::Output {
    let mut planned = Vec::with_capacity(steps.len());
    let mut script = VecDeque::with_capacity(steps.len());
    for (index, step) in steps.iter().enumerate() {
        let arrived = Arc::new(AtomicBool::new(false));
        let (release, released) = mpsc::channel();
        script.push_back(HeldAnswer {
            method: step.method,
            arrived: Arc::clone(&arrived),
            release: released,
        });
        let name = format!("{label}: step {} ({})", index + 1, step.method);
        planned.push((name, step, arrived, release));
    }
    *holds.0.lock().expect("hold mutex poisoned") = script;
    let mut expected = Instant::now();
    drive_call(call, |probe| async move {
        for (name, step, arrived, release) in planned {
            wait_until(&name, || arrived.load(Ordering::SeqCst) || probe.finished()).await;
            assert!(
                arrived.load(Ordering::SeqCst),
                "{name}: the call ended before the request arrived"
            );
            assert!(
                !probe.finished(),
                "{name}: the call ended with the request unanswered"
            );
            assert_eq!(
                Instant::now(),
                expected,
                "{name}: the clock moved outside a step"
            );
            tokio::time::advance(step.time).await;
            expected += step.time;
            (step.action)();
            assert!(
                release.send(()).is_ok(),
                "{name}: the double no longer waits for the release"
            );
        }
    })
    .await
}

/// Moves the held clock onto `at` and checks that the driven call's next wake
/// reads `at`.
///
/// The call must already be in the state the bound follows, with no I/O left
/// for it to read. It parks, then the clock moves to one millisecond before
/// `at`, the resolution of Tokio's timers. There the call is parked again and
/// has not woken, and `early` runs the caller's own checks. The last
/// millisecond then wakes it.
///
/// # Panics
///
/// Panics, naming `what`, when the call wakes before `at` or when its next
/// wake reads another instant, and when a wait exceeds [`HANG_LIMIT`].
pub async fn wake_at(probe: &Probe, at: Instant, what: &str, early: impl FnOnce()) {
    const TICK: Duration = Duration::from_millis(1);
    wait_until(&format!("parking before the clock moves to {what}"), || {
        probe.parked()
    })
    .await;
    let woken = probe.wakes().len();
    tokio::time::advance(at - TICK - Instant::now()).await;
    // A call that ended early never parks again; the check below reports its
    // wake.
    wait_until(&format!("parking one tick before {what}"), || {
        probe.parked() || probe.finished()
    })
    .await;
    let woke_early = probe.wakes().split_off(woken);
    assert!(
        woke_early.is_empty(),
        "the call woke at {woke_early:?}, before {what} at {at:?}"
    );
    early();
    tokio::time::advance(TICK).await;
    wait_until(what, || probe.wakes().len() > woken).await;
    assert_eq!(probe.wakes()[woken], at, "{what} wakes the call");
}

/// The number of answers the RPC client has read on this thread.
///
/// The client emits its answer event in the task poll that reads the answer, and
/// what the call does next without I/O, such as arming a timer, belongs to that
/// poll. The request count of a server rises before its answer leaves, so it does
/// not show that.
#[derive(Clone, Debug)]
pub struct RpcAnswers {
    read: Arc<AtomicUsize>,
    /// Keeps the interest of every callsite current while the count runs.
    _inert: tracing::Dispatch,
}

impl RpcAnswers {
    /// Counts from now until the returned guard drops, on this thread.
    #[must_use]
    pub fn count() -> (Self, tracing::subscriber::DefaultGuard) {
        use tracing_subscriber::layer::SubscriberExt as _;

        let answers = Self {
            read: Arc::default(),
            _inert: inert_dispatcher(),
        };
        let guard =
            tracing::subscriber::set_default(tracing_subscriber::registry().with(answers.clone()));
        tracing::callsite::rebuild_interest_cache();
        (answers, guard)
    }

    /// The number of answers read so far.
    #[must_use]
    pub fn read(&self) -> usize {
        self.read.load(Ordering::SeqCst)
    }

    /// Waits until `answers` answers are read, then lets the bound at `at` wake the
    /// call as [`wake_at`] does. A call that ends earlier ends the wait.
    ///
    /// # Panics
    ///
    /// Panics as [`wait_until`] and [`wake_at`] do.
    pub async fn wake_after(&self, answers: usize, probe: &Probe, at: Instant, what: &str) {
        wait_until(&format!("answer {answers} before {what}"), || {
            probe.finished() || self.read() >= answers
        })
        .await;
        if !probe.finished() {
            wake_at(probe, at, what, || {}).await;
        }
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for RpcAnswers {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if event.metadata().target() == RAW_TRANSPORT_LOG_TARGET {
            let mut fields = WarningFields::default();
            event.record(&mut fields);
            let answer = fields
                .0
                .get("message")
                .is_some_and(|message| message.starts_with("response = "));
            self.read.fetch_add(usize::from(answer), Ordering::SeqCst);
        }
    }
}
