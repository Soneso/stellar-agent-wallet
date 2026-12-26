//! Tools for tests of how long the code under test waits.
//!
//! Such a test runs on a current-thread runtime with a paused Tokio clock.
//! [`ClockHold`] or [`drive_call`] keeps that clock still during real I/O, so
//! that only `tokio::time::advance` moves it. Measure from the instant at which
//! the code sets its limit to the instant at which it reports the end; a wider
//! span also counts the work of the test.
//!
//! [`wake_at`] proves that one limit ends a wait. [`RpcAnswers::wake_after`] does
//! so for a limit that starts after an RPC answer. [`drive_held_answers`] lets
//! time pass while an answer is outstanding.

// A mutex here is poisoned only after a panic of another thread of the test.
#![allow(clippy::expect_used)]

use std::collections::VecDeque;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use tokio::time::Instant;

use crate::log_capture::{RAW_TRANSPORT_LOG_TARGET, WarningFields, inert_dispatcher};

/// The real time after which [`wait_until`] and [`drive_call`] report a hang. It
/// is long because a loaded host delays real I/O.
pub const HANG_LIMIT: Duration = Duration::from_secs(300);

/// The first instant at which something happened, on the Tokio clock.
///
/// Clones share the record, so a mock can mark it and the test can read it.
#[derive(Clone, Debug, Default)]
pub struct Stamp(Arc<Mutex<Option<Instant>>>);

impl Stamp {
    /// Records the current instant, unless one is recorded already.
    ///
    /// # Panics
    ///
    /// Panics if another thread panicked while it held the record.
    pub fn mark(&self) {
        self.0
            .lock()
            .expect("stamp mutex poisoned")
            .get_or_insert_with(Instant::now);
    }

    /// Returns the recorded instant.
    ///
    /// # Panics
    ///
    /// Panics as [`Self::mark`] does.
    #[must_use]
    pub fn at(&self) -> Option<Instant> {
        *self.0.lock().expect("stamp mutex poisoned")
    }

    /// Returns the recorded instant.
    ///
    /// # Panics
    ///
    /// Panics with the name `boundary` when nothing is recorded.
    #[must_use]
    pub fn get(&self, boundary: &str) -> Instant {
        let at = self.at();
        assert!(at.is_some(), "{boundary} was never reached");
        at.expect("the boundary was reached")
    }
}

/// Keeps a paused Tokio clock still until it drops.
///
/// A paused clock jumps to the next timer whenever the runtime is idle, also
/// while it waits for real I/O. A running blocking task prevents that, so this
/// type runs one. Create it on a current-thread runtime, before the code under
/// test sets a timer.
#[derive(Debug)]
pub struct ClockHold {
    release: Option<mpsc::Sender<()>>,
}

impl ClockHold {
    /// Holds the clock of the current runtime.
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

/// Gives the runtime `real` time for its I/O without moving a paused clock.
///
/// # Panics
///
/// Panics outside a Tokio runtime.
pub async fn let_io_run(real: Duration) {
    tokio::task::spawn_blocking(move || std::thread::sleep(real))
        .await
        .expect("the pause task runs");
}

/// Waits until `ready` returns true, without moving a paused clock.
///
/// # Panics
///
/// Panics with `what` after [`HANG_LIMIT`] of real time.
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

/// The view of a [`drive_call`] driver on the call.
///
/// The call is parked when its last poll returned pending and nothing has woken
/// it since. Clones share one record.
#[derive(Clone, Debug, Default)]
pub struct Probe(Arc<Mutex<Polls>>);

#[derive(Debug, Default)]
struct Polls {
    parked: bool,
    finished: bool,
    wakes: Vec<Instant>,
}

impl Probe {
    /// Whether the call is parked.
    ///
    /// # Panics
    ///
    /// Panics if another thread panicked while it held the record.
    #[must_use]
    pub fn parked(&self) -> bool {
        self.0.lock().expect("probe mutex poisoned").parked
    }

    /// Whether the call has returned.
    ///
    /// # Panics
    ///
    /// Panics as [`Self::parked`] does.
    #[must_use]
    pub fn finished(&self) -> bool {
        self.0.lock().expect("probe mutex poisoned").finished
    }

    /// Returns the Tokio instant of each wake of the call, in order.
    ///
    /// # Panics
    ///
    /// Panics as [`Self::parked`] does.
    #[must_use]
    pub fn wakes(&self) -> Vec<Instant> {
        self.0.lock().expect("probe mutex poisoned").wakes.clone()
    }

    fn woke(&self) {
        let mut polls = self.0.lock().expect("probe mutex poisoned");
        polls.parked = false;
        polls.wakes.push(Instant::now());
    }

    /// Polls `call` and records its wakes. A wake during the poll leaves the call
    /// unparked, because it will be polled again.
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

/// Runs `call` beside `drive`, which moves the clock, and returns the output of
/// `call`.
///
/// Both have to end. The clock stays still in that time without a
/// [`ClockHold`], because the time limit runs as a blocking task.
///
/// # Panics
///
/// Panics outside a Tokio runtime, and when the two do not end within
/// [`HANG_LIMIT`] of real time.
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
    // Dropping `cancel` ends the watchdog early.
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

/// Holds back answers of a mocked RPC endpoint while the clock moves.
///
/// The mock calls [`Self::hold`] with the method of each request before it
/// answers. [`drive_held_answers`] sets which answers wait. Clones share that
/// list.
#[derive(Clone, Debug, Default)]
pub struct AnswerHolds(Arc<Mutex<VecDeque<HeldAnswer>>>);

#[derive(Debug)]
struct HeldAnswer {
    method: &'static str,
    arrived: Arc<AtomicBool>,
    /// Ends the wait with a message, or by closing when the test fails.
    release: mpsc::Receiver<()>,
}

impl AnswerHolds {
    /// Blocks the thread until the next step of [`drive_held_answers`] releases
    /// the answer, if that step waits for `method`. It returns at once otherwise.
    ///
    /// # Panics
    ///
    /// Panics if another thread panicked while it held the list.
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

/// One answer that [`drive_held_answers`] holds back.
#[derive(Clone, Copy)]
pub struct HeldStep<'a> {
    method: &'static str,
    time: Duration,
    action: &'a dyn Fn(),
}

impl<'a> HeldStep<'a> {
    /// Moves the clock by `time` while the answer to `method` waits.
    #[must_use]
    pub const fn new(method: &'static str, time: Duration) -> Self {
        Self {
            method,
            time,
            action: &|| {},
        }
    }

    /// Runs `action` after the clock has moved. It runs on the thread of the
    /// test, so it can also move a clock that is local to that thread.
    #[must_use]
    pub const fn then(self, action: &'a dyn Fn()) -> Self {
        Self { action, ..self }
    }
}

/// Runs `call` and returns its output, while each step delays one answer.
///
/// A step waits for the request of its method, moves the clock, runs its action,
/// and releases the answer. The steps run in order.
///
/// The mock has to answer on another thread, as `wiremock` does. Otherwise it
/// would block the driver.
///
/// # Panics
///
/// Panics with `label` when `call` ends before the request of a step arrives or is
/// answered, or when the mock stopped waiting before the release. It also panics
/// when the clock moved before the first step or between two steps, and as
/// [`drive_call`] does.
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

/// Moves the clock to `at` and proves that this instant, and none before it,
/// wakes the call.
///
/// Call it when the call has set the limit under test and has no I/O left. The
/// clock first stops one millisecond before `at`, the resolution of Tokio's
/// timers. `early` runs there, for checks of the state before the limit.
///
/// # Panics
///
/// Panics with `what` when the call wakes early or at another instant, or when it
/// does not park or wake within [`HANG_LIMIT`]. It also panics when `at` is less
/// than one millisecond away.
pub async fn wake_at(probe: &Probe, at: Instant, what: &str, early: impl FnOnce()) {
    const TICK: Duration = Duration::from_millis(1);
    wait_until(&format!("parking before the clock moves to {what}"), || {
        probe.parked()
    })
    .await;
    let woken = probe.wakes().len();
    tokio::time::advance(at - TICK - Instant::now()).await;
    // A call that ended early never parks again. The check below reports its wake.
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

/// Counts the answers that the RPC client has read on this thread.
///
/// The client logs an answer in the same task poll that reads it. Whatever the
/// call then does without I/O, such as setting a timer, belongs to that poll too.
/// The request count of a mock is no substitute, because it rises before the
/// answer is sent.
#[derive(Clone, Debug)]
pub struct RpcAnswers {
    read: Arc<AtomicUsize>,
    /// Keeps the count complete; see [`inert_dispatcher`].
    _inert: tracing::Dispatch,
}

impl RpcAnswers {
    /// Counts from now until the returned guard drops.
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

    /// Returns the number of answers read so far.
    #[must_use]
    pub fn read(&self) -> usize {
        self.read.load(Ordering::SeqCst)
    }

    /// Waits until `answers` answers are read, then checks the limit at `at` as
    /// [`wake_at`] does.
    ///
    /// When the call ends earlier, this returns without a check. The caller has
    /// to assert on the output of the call.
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
