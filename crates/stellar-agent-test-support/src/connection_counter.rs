//! A loopback listener that counts TCP connections, for a test that a client
//! made no contact with an `https://` endpoint.
//!
//! An HTTP mock cannot show this. A TLS handshake is no HTTP request, so the mock
//! records nothing even when the client did connect.

use std::io::ErrorKind;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const POLL_INTERVAL: Duration = Duration::from_millis(5);

const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// A listener on `127.0.0.1` that counts each connection and closes it at once.
///
/// The client fails fast, whatever protocol it speaks. The listener closes when
/// the counter drops.
pub struct ConnectionCounter {
    address: SocketAddr,
    shared: Arc<Shared>,
    worker: Option<JoinHandle<()>>,
}

struct Shared {
    listener: TcpListener,
    /// The clients counted so far. Every accept holds this lock, so the worker
    /// never takes the probe of a count that is under way.
    accepted: Mutex<usize>,
    shutdown: AtomicBool,
}

enum Accept {
    Connection(SocketAddr),
    /// The client gave up before the accept, but it did make contact.
    Aborted,
    Empty,
}

/// The queue of connections to accept. The unit tests replace the listener by a
/// scripted queue, to deliver a connection late or fail an accept.
trait AcceptSource {
    /// Keeps the probe open while it lives.
    type Probe;

    /// Returns the probe and the address that the listener sees it from.
    fn open_probe(&self) -> std::io::Result<(Self::Probe, SocketAddr)>;

    /// Accepts one connection, closes it, and returns the address of the client.
    fn accept_raw(&self) -> std::io::Result<SocketAddr>;

    fn accept_one(&self) -> std::io::Result<Accept> {
        loop {
            match self.accept_raw() {
                Ok(peer) => return Ok(Accept::Connection(peer)),
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset
                    ) =>
                {
                    return Ok(Accept::Aborted);
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(Accept::Empty),
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
    }
}

impl AcceptSource for TcpListener {
    type Probe = TcpStream;

    fn open_probe(&self) -> std::io::Result<(TcpStream, SocketAddr)> {
        let probe = TcpStream::connect(self.local_addr()?)?;
        let address = probe.local_addr()?;
        Ok((probe, address))
    }

    fn accept_raw(&self) -> std::io::Result<SocketAddr> {
        self.accept().map(|(_stream, peer)| peer)
    }
}

/// Counts every connection that is queued ahead of a probe of its own.
///
/// The queue is emptied before the probe connects. The worker is locked out in
/// that time, so a full queue would block the probe.
fn count_through_probe<S: AcceptSource>(
    source: &S,
    accepted: &mut usize,
) -> std::io::Result<usize> {
    while let Accept::Connection(_) | Accept::Aborted = source.accept_one()? {
        *accepted += 1;
    }
    let (_probe, probe_address) = source.open_probe()?;
    let deadline = Instant::now() + PROBE_TIMEOUT;
    loop {
        match source.accept_one()? {
            Accept::Connection(peer) if peer == probe_address => return Ok(*accepted),
            Accept::Connection(_) | Accept::Aborted => *accepted += 1,
            Accept::Empty if Instant::now() >= deadline => {
                return Err(std::io::Error::new(
                    ErrorKind::TimedOut,
                    "the connection counter's probe never reached the accept queue",
                ));
            }
            Accept::Empty => std::thread::sleep(POLL_INTERVAL),
        }
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, usize> {
        self.accepted.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn drain(&self) {
        let mut accepted = self.lock();
        while let Ok(Accept::Connection(_) | Accept::Aborted) = self.listener.accept_one() {
            *accepted += 1;
        }
    }
}

impl ConnectionCounter {
    /// Starts to listen on a free port of `127.0.0.1`.
    ///
    /// # Errors
    ///
    /// Returns an error when the listener or its worker thread cannot be set up.
    pub fn start() -> std::io::Result<Self> {
        let mut counter = Self::bind()?;
        let worker_state = Arc::clone(&counter.shared);
        let worker = std::thread::Builder::new()
            .name("connection-counter".to_owned())
            .spawn(move || {
                while !worker_state.shutdown.load(Ordering::Acquire) {
                    worker_state.drain();
                    std::thread::sleep(POLL_INTERVAL);
                }
            })?;
        counter.worker = Some(worker);
        Ok(counter)
    }

    fn bind() -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        Ok(Self {
            address,
            shared: Arc::new(Shared {
                listener,
                accepted: Mutex::new(0),
                shutdown: AtomicBool::new(false),
            }),
            worker: None,
        })
    }

    /// The address of the listener as `https://127.0.0.1:<port>`.
    #[must_use]
    pub fn https_uri(&self) -> String {
        format!("https://{}", self.address)
    }

    /// Returns how many connections clients have made since the start.
    ///
    /// Every connection that was complete before this call is included. A client's
    /// `connect` can return before the listener has queued the connection.
    /// Therefore the call opens a probe connection of its own and counts what
    /// arrives ahead of it. The probe itself is not counted.
    ///
    /// # Errors
    ///
    /// Returns an error when the probe or the listener fails, and
    /// [`ErrorKind::TimedOut`] when the probe does not arrive within ten seconds.
    /// Use no count of this counter after an error: a late probe can then count as
    /// a client.
    pub fn accepted(&self) -> std::io::Result<usize> {
        let mut accepted = self.shared.lock();
        count_through_probe(&self.shared.listener, &mut accepted)
    }
}

impl Drop for ConnectionCounter {
    fn drop(&mut self) {
        self.shared.shutdown.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            // A panic of the worker leaves nothing to release.
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, reason = "test-only fixture setup")]

    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::io::Read;
    use std::net::{Ipv4Addr, SocketAddrV4};

    use super::*;

    const CLIENT: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 50_001));
    const SECOND_CLIENT: SocketAddr =
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 50_002));
    const PROBE: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 50_003));

    /// `queued` waits when the count begins. `late` arrives when the probe opens,
    /// ahead of it. Opening the probe while `queued` holds an entry fails, because
    /// a count has to empty the queue first.
    struct ScriptedQueue {
        queued: RefCell<VecDeque<std::io::Result<SocketAddr>>>,
        late: RefCell<Vec<std::io::Result<SocketAddr>>>,
    }

    impl ScriptedQueue {
        fn new(
            queued: Vec<std::io::Result<SocketAddr>>,
            late: Vec<std::io::Result<SocketAddr>>,
        ) -> Self {
            Self {
                queued: RefCell::new(queued.into()),
                late: RefCell::new(late),
            }
        }
    }

    impl AcceptSource for ScriptedQueue {
        type Probe = ();

        fn open_probe(&self) -> std::io::Result<((), SocketAddr)> {
            let mut queued = self.queued.borrow_mut();
            if !queued.is_empty() {
                return Err(std::io::Error::other(
                    "the probe was opened behind a queued connection",
                ));
            }
            queued.extend(self.late.borrow_mut().drain(..));
            queued.push_back(Ok(PROBE));
            Ok(((), PROBE))
        }

        fn accept_raw(&self) -> std::io::Result<SocketAddr> {
            self.queued
                .borrow_mut()
                .pop_front()
                .unwrap_or_else(|| Err(ErrorKind::WouldBlock.into()))
        }
    }

    #[test]
    fn the_count_includes_a_connection_queued_after_it_began() {
        let source = ScriptedQueue::new(vec![], vec![Ok(CLIENT)]);
        let mut accepted = 0;
        assert_eq!(
            count_through_probe(&source, &mut accepted).expect("connection count"),
            1
        );
        assert_eq!(accepted, 1);
        assert!(
            source.queued.borrow().is_empty(),
            "the probe is taken off the queue"
        );
    }

    #[test]
    fn the_count_drains_the_queue_before_it_probes() {
        let source = ScriptedQueue::new(vec![Ok(CLIENT), Ok(SECOND_CLIENT)], vec![]);
        let mut accepted = 0;
        assert_eq!(
            count_through_probe(&source, &mut accepted).expect("connection count"),
            2
        );
    }

    /// An interrupted accept says nothing about a client, so it does not count.
    #[test]
    fn an_aborted_or_reset_connection_counts_as_contact() {
        let source = ScriptedQueue::new(
            vec![
                Err(ErrorKind::ConnectionReset.into()),
                Err(ErrorKind::Interrupted.into()),
                Err(ErrorKind::ConnectionAborted.into()),
            ],
            vec![Err(ErrorKind::ConnectionReset.into()), Ok(CLIENT)],
        );
        let mut accepted = 0;
        assert_eq!(
            count_through_probe(&source, &mut accepted).expect("connection count"),
            4
        );
    }

    #[test]
    fn counts_nothing_without_a_connection() {
        let counter = ConnectionCounter::start().expect("loopback listener");
        assert_eq!(counter.accepted().expect("connection count"), 0);
        assert_eq!(
            counter.accepted().expect("connection count"),
            0,
            "the probe connection of a count is never counted"
        );
    }

    #[test]
    fn counts_each_tcp_connection() {
        let counter = ConnectionCounter::start().expect("loopback listener");
        for expected in 1..=3 {
            drop(TcpStream::connect(counter.address).expect("loopback connect"));
            assert_eq!(counter.accepted().expect("connection count"), expected);
        }
    }

    /// Without a worker, only the call itself can accept the connection.
    #[test]
    fn counts_a_connection_its_own_call_accepts() {
        let counter = ConnectionCounter::bind().expect("loopback listener");
        let mut clients = Vec::new();
        for expected in 1..=64 {
            clients.push(TcpStream::connect(counter.address).expect("loopback connect"));
            assert_eq!(counter.accepted().expect("connection count"), expected);
        }
    }

    #[test]
    fn counts_every_connection_completed_before_the_call() {
        // All clients wait in the backlog of the listener at the same time, so it
        // has to hold them.
        const CLIENTS: usize = 64;
        let counter = ConnectionCounter::bind().expect("loopback listener");
        let clients: Vec<TcpStream> = (0..CLIENTS)
            .map(|_| TcpStream::connect(counter.address).expect("loopback connect"))
            .collect();
        assert_eq!(counter.accepted().expect("connection count"), CLIENTS);
        assert_eq!(clients.len(), CLIENTS);
    }

    #[test]
    fn https_uri_names_the_bound_loopback_port() {
        let counter = ConnectionCounter::start().expect("loopback listener");
        assert_eq!(
            counter.https_uri(),
            format!("https://127.0.0.1:{}", counter.address.port())
        );
    }

    #[test]
    fn closes_each_accepted_connection() {
        let counter = ConnectionCounter::start().expect("loopback listener");
        let mut stream = TcpStream::connect(counter.address).expect("loopback connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("read timeout");
        let mut buffer = [0_u8; 1];
        // A timeout means that the connection stayed open.
        let closed = match stream.read(&mut buffer) {
            Ok(read) => read == 0,
            Err(error) => !matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
        };
        assert!(closed, "the counter must close the connection");
        assert_eq!(counter.accepted().expect("connection count"), 1);
    }
}
