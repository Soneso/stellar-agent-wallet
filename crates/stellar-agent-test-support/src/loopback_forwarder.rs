//! The TCP forwarder of [`crate::second_loopback_host`].

#![allow(
    clippy::panic,
    clippy::expect_used,
    reason = "a fixture that cannot be set up fails the calling test"
)]

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener as StdTcpListener};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Runtime;

const BIND_ATTEMPTS: usize = 64;

/// The pause after a failed accept, so that the loop does not spin while the
/// process has no free file descriptor.
const ACCEPT_RETRY_PAUSE: Duration = Duration::from_millis(10);

#[cfg(unix)]
const ADDRESS_FAMILY_UNSUPPORTED: i32 = libc::EAFNOSUPPORT;

/// `WSAEAFNOSUPPORT`.
#[cfg(windows)]
const ADDRESS_FAMILY_UNSUPPORTED: i32 = 10047;

/// A mock port keeps one forwarder until the process ends. If the mock stops and
/// another server takes its port, the forwarder leads there.
///
/// # Panics
///
/// Panics when no listener can be bound or served, or when 64 ports in turn are
/// taken on `[::1]`.
pub(crate) fn forwarder_port(mock_port: u16) -> u16 {
    static FORWARDERS: OnceLock<Mutex<HashMap<u16, u16>>> = OnceLock::new();
    let mut forwarders = FORWARDERS
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if let Some(&port) = forwarders.get(&mock_port) {
        return port;
    }
    let (port, listeners) = bind_both_families();
    for listener in listeners {
        serve(listener, mock_port);
    }
    forwarders.insert(mock_port, port);
    port
}

/// Binds the same port on `127.0.0.1` and `[::1]`.
///
/// Without an IPv6 loopback, the IPv4 listener serves alone. A client that tries
/// `::1` first then goes on to `127.0.0.1`.
fn bind_both_families() -> (u16, Vec<StdTcpListener>) {
    for _ in 0..BIND_ATTEMPTS {
        let ipv4 = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap_or_else(|error| panic!("the forwarder cannot bind 127.0.0.1: {error}"));
        let port = ipv4
            .local_addr()
            .expect("a bound listener has a local address")
            .port();
        match StdTcpListener::bind((Ipv6Addr::LOCALHOST, port)) {
            Ok(ipv6) => return (port, vec![ipv4, ipv6]),
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => {}
            Err(error) if ipv6_loopback_unavailable(&error) => return (port, vec![ipv4]),
            Err(error) => panic!("the forwarder cannot bind [::1]:{port}: {error}"),
        }
    }
    panic!(
        "no port was free on both 127.0.0.1 and [::1] in {BIND_ATTEMPTS} attempts: another \
         process holds the IPv6 loopback at every port tried"
    )
}

fn ipv6_loopback_unavailable(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::AddrNotAvailable
        || error.raw_os_error() == Some(ADDRESS_FAMILY_UNSUPPORTED)
}

fn serve(listener: StdTcpListener, mock_port: u16) {
    listener
        .set_nonblocking(true)
        .expect("a loopback listener switches to non-blocking mode");
    runtime().spawn(async move {
        let listener = TcpListener::from_std(listener)
            .expect("the forwarder runtime registers a loopback listener");
        loop {
            match listener.accept().await {
                Ok((inbound, _)) => {
                    tokio::spawn(forward(inbound, mock_port));
                }
                Err(_) => tokio::time::sleep(ACCEPT_RETRY_PAUSE).await,
            }
        }
    });
}

/// Copies both directions between `inbound` and the mock until both have ended
/// or one fails. If the mock cannot be reached, the client sees a closed
/// connection.
async fn forward(mut inbound: TcpStream, mock_port: u16) {
    let Ok(mut upstream) = TcpStream::connect((Ipv4Addr::LOCALHOST, mock_port)).await else {
        return;
    };
    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut upstream).await;
}

/// The runtime of all forwarders. It is separate from the runtime of a test,
/// which can block while a subprocess uses the forwarder.
fn runtime() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("loopback-forwarder")
            .enable_io()
            .enable_time()
            .build()
            .expect("the forwarder runtime starts")
    })
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::second_loopback_host;

    /// Holds `[::1]:port` as a foreign process would, and closes each connection.
    /// Without an IPv6 loopback, the test runs without this obstacle.
    async fn occupy_ipv6_loopback(port: u16) {
        if let Ok(listener) = TcpListener::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, port))).await
        {
            tokio::spawn(async move {
                while let Ok((connection, _)) = listener.accept().await {
                    drop(connection);
                }
            });
        }
    }

    #[tokio::test]
    async fn a_listener_on_the_ipv6_loopback_at_the_mock_port_does_not_take_the_request() {
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/probe"))
            .respond_with(ResponseTemplate::new(200).set_body_string("the mock"))
            .expect(1)
            .mount(&mock)
            .await;
        occupy_ipv6_loopback(mock.address().port()).await;

        let url = second_loopback_host(&mock.uri());
        // Tries [::1] first on every host. Port 0 stands for the port of the URL.
        let client = reqwest::Client::builder()
            .resolve_to_addrs(
                "localhost",
                &[
                    SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
                    SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                ],
            )
            .no_proxy()
            .build()
            .expect("a plain HTTP client");
        let response = client
            .get(format!("{url}/probe"))
            .send()
            .await
            .expect("the request reaches the mock");
        assert_eq!(response.status(), 200);
        assert_eq!(response.text().await.expect("the mock's body"), "the mock");
        mock.verify().await;
    }

    #[tokio::test]
    async fn the_url_names_localhost_at_the_forwarder_port_with_the_mock_scheme_and_path() {
        let mock = MockServer::start().await;
        let mock_port = mock.address().port();
        occupy_ipv6_loopback(mock_port).await;

        let url = second_loopback_host(&format!("{}/rpc/v1", mock.uri()));
        let rest = url
            .strip_prefix("http://localhost:")
            .unwrap_or_else(|| panic!("an http URL on localhost: {url}"));
        let (port, path) = rest
            .split_once('/')
            .unwrap_or_else(|| panic!("a port and a path: {url}"));
        let port: u16 = port.parse().expect("a port number");
        assert_ne!(port, mock_port, "the port of the forwarder, not the mock's");
        assert_eq!(path, "rpc/v1");
        assert_eq!(
            second_loopback_host(&mock.uri()),
            format!("http://localhost:{port}"),
            "one forwarder serves the mock"
        );
    }
}
