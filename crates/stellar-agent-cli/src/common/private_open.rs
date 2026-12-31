//! Opens a loopback URL that carries a secret, without putting the URL into process arguments.
//!
//! A platform launcher passes its argument to a child process, and other local users can read the
//! arguments of a process. [`open_private`] therefore writes the URL into a redirect file that only
//! the current user can read, and gives the launcher the `file://` URL of that file.
//!
//! The order in [`open_private_at`] must hold: create the directory, create the file, verify that
//! both are private, and only then write the URL. No failure falls back to giving the URL to the
//! launcher. A platform without private directories refuses.

#[cfg(any(unix, windows))]
use std::fs::{File, OpenOptions};
use std::io;
#[cfg(any(unix, windows))]
use std::io::Write as _;
use std::path::{Path, PathBuf};

use rand_core::{OsRng, RngCore as _};
use url::{Host, Url};

#[cfg(any(unix, windows))]
const REDIRECT_FILE_NAME: &str = "open.html";

const DIRECTORY_PREFIX: &str = "stellar-agent-open-";

/// Length of the random name suffix: 128 bits, so nobody can guess the name and create the path
/// first.
const DIRECTORY_SUFFIX_BYTES: usize = 16;

#[cfg(any(unix, windows))]
const PRINTED_URL_HINT: &str =
    "If it does not open, use the address the command printed in the terminal.";

/// A remote terminal can be on a different computer from the browser.
pub(crate) const PRIVATE_NOTICE: &str = "The page opens in the browser of this computer.";

/// The terminal shows no address here, so only a new run gives the operator another one.
pub(crate) const PRIVATE_HINT: &str =
    "If it does not open, press Ctrl-C in the terminal and run the command again.";

/// Whether the command that opens a redirect file also printed the URL. The redirect page tells the
/// operator accordingly what to do when the redirect does not happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Handoff {
    PrintedUrl,
    Private,
}

#[cfg(any(unix, windows))]
impl Handoff {
    fn hint(self) -> &'static str {
        match self {
            Self::PrintedUrl => PRINTED_URL_HINT,
            Self::Private => PRIVATE_HINT,
        }
    }
}

/// Owns a redirect file and its directory, and tries to remove both on [`PrivateOpen::close`] or
/// drop.
///
/// Hold it for as long as the browser may still read the file. `Debug` shows nothing, so a log
/// never says where the secret is.
pub(crate) struct PrivateOpen {
    directory: PathBuf,
    file: PathBuf,
    removed: bool,
}

impl std::fmt::Debug for PrivateOpen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateOpen").finish_non_exhaustive()
    }
}

impl PrivateOpen {
    /// Removes the file and its directory, and reports a failure, which a drop only logs.
    ///
    /// # Errors
    ///
    /// The first removal error. A path that is already gone is no error.
    pub(crate) fn close(mut self) -> io::Result<()> {
        self.remove()
    }

    fn remove(&mut self) -> io::Result<()> {
        if self.removed {
            return Ok(());
        }
        self.removed = true;
        let file = remove_if_present(std::fs::remove_file(&self.file));
        let directory = remove_if_present(std::fs::remove_dir(&self.directory));
        file.and(directory)
    }

    /// The redirect file's path.
    #[cfg(test)]
    pub(crate) fn file_path(&self) -> &Path {
        &self.file
    }
}

impl Drop for PrivateOpen {
    fn drop(&mut self) {
        if let Err(error) = self.remove() {
            tracing::debug!(
                error.kind = ?error.kind(),
                "private browser handoff: redirect file cleanup failed"
            );
        }
    }
}

fn remove_if_present(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// Opens `url` through a private redirect file in the system's temporary directory.
///
/// `opener` receives only the file's `file://` URL.
///
/// # Errors
///
/// When `url` is no wallet loopback URL, when the directory or the file cannot be created and
/// verified, or when `opener` fails. The guard then tries to remove what was created, as a drop
/// does. No error text contains `url`.
pub(crate) fn open_private(
    url: &str,
    handoff: Handoff,
    opener: impl FnOnce(&str) -> io::Result<()>,
) -> io::Result<PrivateOpen> {
    open_private_in(&std::env::temp_dir(), url, handoff, opener)
}

/// [`open_private`] for a command that already printed the URL.
///
/// When the open fails, it tells the operator to use `printed_at`, the place where the URL was
/// printed, and returns `None`.
pub(crate) fn open_or_point_to_handoff(
    url: &str,
    opener: impl FnOnce(&str) -> io::Result<()>,
    printed_at: &str,
) -> Option<PrivateOpen> {
    match open_private(url, Handoff::PrintedUrl, opener) {
        Ok(guard) => Some(guard),
        Err(error) => {
            #[allow(
                clippy::print_stderr,
                reason = "CLI binary intentional user output: manual handoff notice"
            )]
            {
                eprintln!(
                    "stellar-agent: could not open the browser ({}); open {printed_at}.",
                    error.kind()
                );
            }
            None
        }
    }
}

pub(crate) fn browser_opener(file_url: &str) -> io::Result<()> {
    webbrowser::open(file_url)
}

fn open_private_in(
    base: &Path,
    url: &str,
    handoff: Handoff,
    opener: impl FnOnce(&str) -> io::Result<()>,
) -> io::Result<PrivateOpen> {
    let mut suffix = [0u8; DIRECTORY_SUFFIX_BYTES];
    OsRng.fill_bytes(&mut suffix);
    let directory = base.join(format!("{DIRECTORY_PREFIX}{}", hex::encode(suffix)));
    open_private_at(&directory, url, handoff, opener)
}

/// Opens `url` through a file in `directory`, which must not exist.
///
/// Another platform than Unix or Windows refuses with `Unsupported`.
fn open_private_at(
    directory: &Path,
    url: &str,
    handoff: Handoff,
    opener: impl FnOnce(&str) -> io::Result<()>,
) -> io::Result<PrivateOpen> {
    let target = loopback_destination(url)?;
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (directory, handoff, opener, target);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "a private browser handoff is not available on this platform",
        ))
    }
    #[cfg(any(unix, windows))]
    {
        create_private_directory(directory)?;
        // From here on a failure drops the guard, which tries to remove the file and the directory.
        let guard = PrivateOpen {
            directory: directory.to_path_buf(),
            file: directory.join(REDIRECT_FILE_NAME),
            removed: false,
        };
        let mut file = create_private_file(&guard.file)?;
        verify_private(&guard.directory, &guard.file)?;
        #[cfg(test)]
        tests::run_before_write(&guard.directory, &guard.file);
        file.write_all(redirect_page(&target, handoff).as_bytes())?;
        file.flush()?;
        file.sync_all()?;
        drop(file);

        let file_url = Url::from_file_path(&guard.file).map_err(|()| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "the redirect file path has no file URL form",
            )
        })?;
        opener(file_url.as_str())?;
        Ok(guard)
    }
}

/// Accepts only an `http` URL on `127.0.0.1`, `localhost` or `::1` with an explicit port and
/// without credentials.
///
/// It also refuses characters that would need quoting in the redirect page.
fn loopback_destination(url: &str) -> io::Result<Url> {
    let refuse = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "the browser handoff accepts only a wallet loopback http URL",
        )
    };
    let parsed = Url::parse(url).map_err(|_| refuse())?;
    let loopback_host = match parsed.host() {
        Some(Host::Domain(domain)) => domain == "localhost",
        Some(Host::Ipv4(ip)) => ip == std::net::Ipv4Addr::LOCALHOST,
        Some(Host::Ipv6(ip)) => ip == std::net::Ipv6Addr::LOCALHOST,
        None => false,
    };
    let plain = parsed
        .as_str()
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&()*+,=%".contains(&b));
    if parsed.scheme() != "http"
        || !loopback_host
        || parsed.port().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || !plain
    {
        return Err(refuse());
    }
    Ok(parsed)
}

/// The content security policy loads nothing and `no-referrer` keeps the file's path from the
/// target.
#[cfg(any(unix, windows))]
fn redirect_page(target: &Url, handoff: Handoff) -> String {
    let hint = handoff.hint();
    let target = stellar_agent_loopback_http::escape::html_escape(target.as_str());
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'">
<meta name="referrer" content="no-referrer">
<meta http-equiv="refresh" content="0;url={target}">
<title>Opening the wallet page</title>
</head>
<body>
<p>Opening the wallet page. {hint}</p>
</body>
</html>
"#
    )
}

#[cfg(unix)]
fn create_private_directory(directory: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    // mkdir(2) fails on any existing path, a symbolic link included, so a
    // pre-placed path is never followed or reused.
    std::fs::DirBuilder::new().mode(0o700).create(directory)
}

#[cfg(unix)]
fn create_private_file(file: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    // O_CREAT | O_EXCL: fails on any existing path, a symbolic link included.
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)
}

#[cfg(unix)]
fn verify_private(directory: &Path, file: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let directory_meta = std::fs::symlink_metadata(directory)?;
    let file_meta = std::fs::symlink_metadata(file)?;
    let private = directory_meta.is_dir()
        && directory_meta.permissions().mode() & 0o077 == 0
        && file_meta.is_file()
        && file_meta.permissions().mode() & 0o077 == 0
        && file_meta.len() == 0;
    if private { Ok(()) } else { Err(not_private()) }
}

#[cfg(windows)]
fn create_private_directory(directory: &Path) -> io::Result<()> {
    stellar_agent_windows_identity::create_owner_only_directory(directory).map_err(io::Error::other)
}

#[cfg(windows)]
fn create_private_file(file: &Path) -> io::Result<File> {
    // CREATE_NEW: fails on any existing path. The file inherits the
    // directory's user-only ACE.
    OpenOptions::new().write(true).create_new(true).open(file)
}

#[cfg(windows)]
fn verify_private(directory: &Path, file: &Path) -> io::Result<()> {
    use stellar_agent_windows_identity::admits_only_current_user;
    let private = admits_only_current_user(directory, true).map_err(io::Error::other)?
        && admits_only_current_user(file, false).map_err(io::Error::other)?
        && std::fs::symlink_metadata(file)?.len() == 0;
    if private { Ok(()) } else { Err(not_private()) }
}

#[cfg(any(unix, windows))]
fn not_private() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "the redirect file is not private to the current user",
    )
}

/// Test probe for the command sites' handoff phases.
///
/// A phase takes its opener and its interrupt as parameters. The probe's
/// opener records every URL it receives. The interrupt records the redirect
/// file during the wait, after any initial poll to register the handler.
#[cfg(test)]
pub(crate) mod handoff_probe {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use std::cell::RefCell;

    use std::io;
    use std::path::PathBuf;

    /// The redirect page at `file_url`, or `None` when the file is absent.
    pub(crate) fn page_at(file_url: &str) -> Option<String> {
        let file = url::Url::parse(file_url).ok()?.to_file_path().ok()?;
        std::fs::read_to_string(file).ok()
    }

    /// Records what a phase's opener receives and what the redirect file held
    /// while the phase waited.
    #[derive(Default)]
    pub(crate) struct HandoffProbe {
        registered: std::cell::Cell<bool>,
        launched: RefCell<Vec<String>>,
        during_wait: RefCell<Option<Option<String>>>,
    }

    impl HandoffProbe {
        /// An opener that records its argument and returns `result`.
        pub(crate) fn opener(
            &self,
            result: io::Result<()>,
        ) -> impl FnOnce(&str) -> io::Result<()> + '_ {
            move |url| {
                self.launched.borrow_mut().push(url.to_owned());
                result
            }
        }

        /// Models a Ctrl-C handler installed on the first poll. The redirect
        /// file only exists when the command polls again after the launch.
        pub(crate) async fn registered_interrupt(&self) -> io::Result<()> {
            self.registered.set(true);
            tokio::task::yield_now().await;
            self.interrupt().await
        }

        /// Even a failed browser launch must start with the handler installed.
        pub(crate) fn refuse_after_registration(&self, url: &str) -> io::Result<()> {
            assert!(
                self.registered.get(),
                "interrupt not polled before browser launch"
            );
            self.opener(Err(io::Error::other("no browser")))(url)
        }

        /// An interrupt that, once the phase waits on it, records the redirect
        /// file's content (`None` when the file is absent) and resolves.
        pub(crate) async fn interrupt(&self) -> io::Result<()> {
            let page = self.launched.borrow().first().and_then(|url| page_at(url));
            *self.during_wait.borrow_mut() = Some(page);
            Ok(())
        }

        /// Every URL the opener received.
        pub(crate) fn launched(&self) -> Vec<String> {
            self.launched.borrow().clone()
        }

        /// The redirect file named by the single URL the opener received.
        pub(crate) fn redirect_file(&self) -> PathBuf {
            let launched = self.launched();
            assert_eq!(launched.len(), 1, "{launched:?}");
            url::Url::parse(&launched[0])
                .unwrap()
                .to_file_path()
                .unwrap()
        }

        /// Asserts the private handoff of `bearer_url`, whose secret part is
        /// `secret`: the opener received exactly one `file://` URL free of the
        /// secret; the file was present and redirected to `bearer_url` while
        /// the phase waited; the file and its directory are gone now.
        pub(crate) fn assert_private_handoff(&self, bearer_url: &str, secret: &str) {
            let launched = self.launched();
            assert_eq!(launched.len(), 1, "{launched:?}");
            assert!(launched[0].starts_with("file://"), "{}", launched[0]);
            assert!(!launched[0].contains(secret), "{}", launched[0]);
            let page = self
                .during_wait
                .borrow()
                .clone()
                .expect("the phase waited on the interrupt");
            let page = page.expect("the redirect file existed while the phase waited");
            assert!(page.contains(bearer_url), "{page}");
            let file = self.redirect_file();
            assert!(!file.exists(), "{}", file.display());
            assert!(!file.parent().unwrap().exists(), "{}", file.display());
        }

        /// Asserts that a failed open made exactly one attempt, with a
        /// `file://` URL free of `secret`, and left no file behind.
        pub(crate) fn assert_failed_open_left_nothing(&self, secret: &str) {
            let launched = self.launched();
            assert_eq!(launched.len(), 1, "{launched:?}");
            assert!(launched[0].starts_with("file://"), "{}", launched[0]);
            assert!(!launched[0].contains(secret), "{}", launched[0]);
            let file = self.redirect_file();
            assert!(!file.parent().unwrap().exists(), "{}", file.display());
        }

        /// Whether the phase waited on the interrupt.
        pub(crate) fn waited(&self) -> bool {
            self.during_wait.borrow().is_some()
        }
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

    use std::cell::RefCell;

    use super::*;

    /// A hook run on the next open after the directory and the file exist and
    /// are verified private, and before any byte is written.
    type BeforeWrite = Box<dyn FnOnce(&Path, &Path)>;

    thread_local! {
        static BEFORE_WRITE: RefCell<Option<BeforeWrite>> = const { RefCell::new(None) };
    }

    /// Clears the hook [`set_before_write`] installed when dropped, whether
    /// or not an open ran it.
    #[cfg(unix)]
    struct BeforeWriteGuard;

    #[cfg(unix)]
    impl Drop for BeforeWriteGuard {
        fn drop(&mut self) {
            BEFORE_WRITE.with(|slot| *slot.borrow_mut() = None);
        }
    }

    /// Installs `hook` for the next open on this thread until the returned
    /// guard drops.
    #[cfg(unix)]
    #[must_use]
    fn set_before_write(hook: impl FnOnce(&Path, &Path) + 'static) -> BeforeWriteGuard {
        BEFORE_WRITE.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
        BeforeWriteGuard
    }

    /// Runs and clears the installed before-write hook, if any.
    pub(super) fn run_before_write(directory: &Path, file: &Path) {
        if let Some(hook) = BEFORE_WRITE.with(|slot| slot.borrow_mut().take()) {
            hook(directory, file);
        }
    }

    const TOKEN: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0";

    fn bearer_url() -> String {
        format!("http://127.0.0.1:41234/bootstrap/{TOKEN}")
    }

    fn entries(dir: &Path) -> Vec<PathBuf> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect()
    }

    /// The launcher sees only a `file://` URL without the bearer secret; the
    /// file it names still holds the redirect when the browser reads it later,
    /// and closing the guard removes it.
    #[test]
    fn private_open_hides_bearer_and_keeps_file_alive() {
        let base = tempfile::tempdir().unwrap();
        let seen = RefCell::new(Vec::<String>::new());
        let guard = open_private_in(base.path(), &bearer_url(), Handoff::Private, |arg| {
            seen.borrow_mut().push(arg.to_owned());
            Ok(())
        })
        .unwrap();

        let seen = seen.into_inner();
        assert_eq!(seen.len(), 1);
        let launched = Url::parse(&seen[0]).unwrap();
        assert_eq!(launched.scheme(), "file");
        assert!(!seen[0].contains(TOKEN));
        assert!(!seen[0].contains("bootstrap"));

        // The browser reads the file after the launcher returned.
        let path = launched.to_file_path().unwrap();
        assert_eq!(path, guard.file_path());
        let directory = path
            .parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap();
        let suffix = directory.strip_prefix(DIRECTORY_PREFIX).unwrap();
        // 128 random bits, hex-encoded.
        assert_eq!(suffix.len(), 32);
        assert!(suffix.bytes().all(|b| b.is_ascii_hexdigit()), "{suffix}");
        let page = std::fs::read_to_string(&path).unwrap();
        assert!(
            page.contains(&format!(
                r#"<meta http-equiv="refresh" content="0;url={}">"#,
                bearer_url()
            )),
            "{page}"
        );
        assert!(page.contains(r#"<meta name="referrer" content="no-referrer">"#));
        assert!(page.contains(r#"content="default-src 'none'""#));
        assert_eq!(page.matches("http://").count(), 1);
        assert!(!page.contains("https://"));
        assert!(!page.contains("<script"));
        assert!(!page.contains("src="));

        guard.close().unwrap();
        assert!(!path.exists());
        assert!(entries(base.path()).is_empty());
    }

    /// The directory and the file are private, and the file still empty, at
    /// the moment the first byte of the secret is written.
    #[cfg(unix)]
    #[test]
    fn private_open_permissions_precede_secret_write() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = tempfile::tempdir().unwrap();
        let observed = std::rc::Rc::new(RefCell::new(None));
        let seen = std::rc::Rc::clone(&observed);
        let _hook = set_before_write(move |dir, file| {
            let dir_meta = std::fs::symlink_metadata(dir).unwrap();
            let file_meta = std::fs::symlink_metadata(file).unwrap();
            *seen.borrow_mut() = Some((
                dir_meta.permissions().mode() & 0o777,
                file_meta.permissions().mode() & 0o777,
                file_meta.len(),
                std::fs::read(file).unwrap(),
            ));
        });
        let guard =
            open_private_in(base.path(), &bearer_url(), Handoff::Private, |_| Ok(())).unwrap();
        let (dir_mode, file_mode, len, content) = observed.take().expect("hook ran");
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
        assert_eq!(len, 0);
        assert!(content.is_empty());
        drop(guard);
    }

    /// A directory path that already exists, as a directory, a symbolic link
    /// to a directory, or a dangling symbolic link, is refused before anything
    /// is written or launched, and the link target is left untouched.
    #[cfg(unix)]
    #[test]
    fn private_open_refuses_unsafe_existing_paths() {
        let base = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();

        let existing = base.path().join("existing");
        std::fs::create_dir(&existing).unwrap();
        let linked = base.path().join("linked");
        std::os::unix::fs::symlink(elsewhere.path(), &linked).unwrap();
        let dangling = base.path().join("dangling");
        let dangling_target = elsewhere.path().join("created-through-link");
        std::os::unix::fs::symlink(&dangling_target, &dangling).unwrap();

        for path in [&existing, &linked, &dangling] {
            let launched = RefCell::new(false);
            let refused = path.clone();
            let _hook = set_before_write(move |_, _| {
                panic!("nothing may be written under {}", refused.display())
            });
            let error = open_private_at(path, &bearer_url(), Handoff::Private, |_| {
                *launched.borrow_mut() = true;
                Ok(())
            })
            .unwrap_err();
            assert_eq!(
                error.kind(),
                io::ErrorKind::AlreadyExists,
                "{}",
                path.display()
            );
            assert!(!launched.into_inner());
            assert!(!error.to_string().contains(TOKEN));
        }
        // The unused hooks were cleared, so no later open on this thread runs one.
        assert!(BEFORE_WRITE.with(|slot| slot.borrow().is_none()));
        assert!(entries(&existing).is_empty());
        assert!(entries(elsewhere.path()).is_empty());
        assert!(!dangling_target.exists());
    }

    /// Every exit removes the file and the directory: an explicit close, a
    /// drop, a failing launcher, a task cancelled while it holds the guard.
    #[test]
    fn private_open_cleans_up_on_all_exits() {
        let base = tempfile::tempdir().unwrap();

        let closed =
            open_private_in(base.path(), &bearer_url(), Handoff::Private, |_| Ok(())).unwrap();
        assert_eq!(entries(base.path()).len(), 1);
        closed.close().unwrap();
        assert!(entries(base.path()).is_empty());

        let dropped =
            open_private_in(base.path(), &bearer_url(), Handoff::Private, |_| Ok(())).unwrap();
        assert_eq!(entries(base.path()).len(), 1);
        drop(dropped);
        assert!(entries(base.path()).is_empty());

        let failed = open_private_in(base.path(), &bearer_url(), Handoff::Private, |_| {
            Err(io::Error::other("no browser"))
        })
        .unwrap_err();
        assert_eq!(failed.to_string(), "no browser");
        assert!(entries(base.path()).is_empty());

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let guard =
                open_private_in(base.path(), &bearer_url(), Handoff::Private, |_| Ok(())).unwrap();
            let task = tokio::spawn(async move {
                let _held = guard;
                std::future::pending::<()>().await;
            });
            tokio::task::yield_now().await;
            assert_eq!(entries(base.path()).len(), 1);
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        });
        assert!(entries(base.path()).is_empty());
    }

    /// Only the wallet's loopback HTTP destinations are accepted, and a
    /// refusal neither launches anything nor echoes the URL.
    #[test]
    fn private_open_accepts_only_wallet_loopback_destinations() {
        for accepted in [
            format!("http://127.0.0.1:1/bootstrap/{TOKEN}"),
            format!("http://localhost:65535/bootstrap/{TOKEN}"),
            "http://localhost:8080/register/AAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            format!("http://[::1]:9/bootstrap/{TOKEN}"),
        ] {
            assert!(loopback_destination(&accepted).is_ok(), "{accepted}");
        }
        let base = tempfile::tempdir().unwrap();
        for refused in [
            format!("https://127.0.0.1:1/bootstrap/{TOKEN}"),
            format!("http://127.0.0.1/bootstrap/{TOKEN}"),
            format!("http://127.0.0.2:1/bootstrap/{TOKEN}"),
            format!("http://example.com:1/bootstrap/{TOKEN}"),
            format!("http://user:pass@127.0.0.1:1/bootstrap/{TOKEN}"),
            format!("http://127.0.0.1:1/bootstrap/{TOKEN}'"),
            format!("http://127.0.0.1:1/bootstrap/{TOKEN};x"),
            format!("file:///tmp/{TOKEN}"),
            format!("javascript:{TOKEN}"),
            TOKEN.to_owned(),
        ] {
            let launched = RefCell::new(false);
            let error = open_private_in(base.path(), &refused, Handoff::Private, |_| {
                *launched.borrow_mut() = true;
                Ok(())
            })
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{refused}");
            assert!(!error.to_string().contains(TOKEN), "{refused}");
            assert!(!launched.into_inner(), "{refused}");
        }
        assert!(entries(base.path()).is_empty());
    }

    /// The redirect page names what the operator can do in each handoff, after
    /// the same opening sentence. A command that printed its URL points to it.
    #[cfg(any(unix, windows))]
    #[test]
    fn the_redirect_page_names_the_way_its_handoff_leaves() {
        let target = Url::parse(&bearer_url()).unwrap();
        for (handoff, hint) in [
            (
                Handoff::PrintedUrl,
                "If it does not open, use the address the command printed in the terminal.",
            ),
            (
                Handoff::Private,
                "If it does not open, press Ctrl-C in the terminal and run the command again.",
            ),
        ] {
            let page = redirect_page(&target, handoff);
            assert!(
                page.contains(&format!("<p>Opening the wallet page. {hint}</p>")),
                "{page}"
            );
        }
        let page = RefCell::new(String::new());
        let guard = open_or_point_to_handoff(
            &bearer_url(),
            |file_url| {
                *page.borrow_mut() = handoff_probe::page_at(file_url).unwrap();
                Ok(())
            },
            "the URL printed above",
        );
        assert!(guard.is_some());
        assert!(page.borrow().contains(PRINTED_URL_HINT), "{page:?}");
    }

    #[test]
    fn private_open_debug_is_redacted() {
        let base = tempfile::tempdir().unwrap();
        let guard =
            open_private_in(base.path(), &bearer_url(), Handoff::Private, |_| Ok(())).unwrap();
        let rendered = format!("{guard:?}");
        assert_eq!(rendered, "PrivateOpen { .. }");
    }
}
