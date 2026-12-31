//! Output capture, audit writers, and filesystem snapshots for CLI tests.

#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test assertions")]

/// Proves shutdown from the server's tasks, independent of reuse of its port.
pub(crate) fn assert_listeners_stopped(tasks: &[tokio::task::AbortHandle], expected: usize) {
    assert_eq!(tasks.len(), expected, "one listener task per bound family");
    for task in tasks {
        assert!(task.is_finished(), "the listener task must have stopped");
    }
}

/// Holds the persisted profile's log as another process would. Enrollment
/// can leave a writer in the registry that the command would otherwise reuse.
pub(crate) fn hold_writer(
    profile: &stellar_agent_core::profile::schema::Profile,
    name: &str,
) -> stellar_agent_core::audit_log::AuditWriter {
    stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(name);
    stellar_agent_network::audit_acquisition::open_unregistered(
        profile,
        name,
        stellar_agent_core::profile::loader::ProfileOrigin::Persisted,
    )
    .expect("hold the audit writer")
}

/// Removes the closing brace and newline of the last audit entry.
pub(crate) fn cut_last_audit_row(path: &std::path::Path) {
    let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    file.set_len(file.metadata().unwrap().len() - 2).unwrap();
}

/// Snapshot entry recorded by [`tree`].
///
/// Lock files (`*.lock`) are recorded by metadata length without reading their
/// contents so Windows `LockFileEx` locks held by another handle never block
/// snapshotting.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum TreeEntry {
    Directory,
    Link(std::path::PathBuf),
    File(Vec<u8>),
    Lock { len: u64 },
}

fn is_lock_file(path: &std::path::Path) -> bool {
    path.file_name()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|name| name.ends_with(".lock"))
}

/// Snapshots sorted relative paths and file contents beneath the root.
pub(crate) fn tree(root: &std::path::Path) -> Vec<(std::path::PathBuf, TreeEntry)> {
    fn walk(
        root: &std::path::Path,
        dir: &std::path::Path,
        out: &mut Vec<(std::path::PathBuf, TreeEntry)>,
    ) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let metadata = path.symlink_metadata().unwrap();
            let link = stellar_agent_core::profile::schema::is_link(&metadata);
            let value = if link {
                TreeEntry::Link(std::fs::read_link(&path).unwrap())
            } else if metadata.is_file() {
                if is_lock_file(&path) {
                    TreeEntry::Lock {
                        len: metadata.len(),
                    }
                } else {
                    TreeEntry::File(std::fs::read(&path).unwrap())
                }
            } else {
                TreeEntry::Directory
            };
            out.push((path.strip_prefix(root).unwrap().to_owned(), value));
            if !link && metadata.is_dir() {
                walk(root, &path, out);
            }
        }
    }
    let mut result = Vec::new();
    walk(root, root, &mut result);
    result.sort();
    result
}

/// Puts a directory at the place of the lock file of the profile `name` in
/// `profiles`. The checks before the first write pass, and every write of the
/// profile file fails.
pub(crate) fn obstruct_profile_write(profiles: &std::path::Path, name: &str) {
    let lock = stellar_agent_core::profile::loader::profile_lock_path(profiles, name);
    // An earlier save leaves its lock file.
    if lock.is_file() {
        std::fs::remove_file(&lock).unwrap();
    }
    std::fs::create_dir_all(lock).unwrap();
}

/// Captures the real output streams of one unit-test process.
pub(crate) fn capture(name: &str) -> Option<(String, String)> {
    capture_with_env(name, &[])
}

pub(crate) const CHILD: &str = "CLI_TEST_CAPTURE_CHILD";

/// The child test process that runs only `name`, with `env` overlaid.
pub(crate) fn child_command(name: &str, env: &[(&str, &str)]) -> std::process::Command {
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    stellar_agent_test_support::cli_child::filter_wallet_environment(&mut command);
    command
        .args([name, "--nocapture", "--test-threads=1", "--format=terse"])
        .env(CHILD, name)
        .envs(env.iter().copied())
        .env("STELLAR_AGENT_TEST_PRESENCE_NO_BROWSER", "1")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY");
    command
}

/// Requires that the test `name` passes in a child whose stderr is a pipe
/// without a reader. Returns `false` in that child, which runs the test body.
pub(crate) fn passes_with_broken_stderr(name: &str) -> bool {
    if std::env::var(CHILD).as_deref() == Ok(name) {
        return false;
    }
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let child = child_command(name, &[]).stderr(writer).output().unwrap();
    let stdout = String::from_utf8_lossy(&child.stdout);
    assert!(child.status.success(), "{stdout}");
    assert!(stdout.contains("1 passed"), "{stdout}");
    true
}

/// Restores an environment variable when a serial test leaves its scope.
pub(crate) struct EnvGuard {
    var: String,
    previous: Option<std::ffi::OsString>,
}

impl EnvGuard {
    /// Clears a variable while the caller holds the default serial test lock.
    #[allow(unsafe_code, reason = "serialized test environment")]
    pub(crate) fn cleared(var: String) -> Self {
        let previous = std::env::var_os(&var);
        // SAFETY: callers hold the default serial test lock through drop.
        unsafe { std::env::remove_var(&var) };
        Self { var, previous }
    }

    /// Sets a variable while the caller holds the default serial test lock.
    #[allow(
        unsafe_code,
        reason = "test-only environment mutation under the serial lock"
    )]
    pub(crate) fn set(var: String, value: &str) -> Self {
        let previous = std::env::var_os(&var);
        // SAFETY: callers hold the default serial test lock during mutation.
        unsafe { std::env::set_var(&var, value) };
        Self { var, previous }
    }
}

impl Drop for EnvGuard {
    #[allow(
        unsafe_code,
        reason = "test-only environment restoration under the serial lock"
    )]
    fn drop(&mut self) {
        // SAFETY: callers retain the default serial test lock until drop.
        unsafe {
            match &self.previous {
                Some(value) => std::env::set_var(&self.var, value),
                None => std::env::remove_var(&self.var),
            }
        }
    }
}

/// Stores the profile `name` with the endpoint `https://{name}.example/` and
/// keyring entries of its own, so several mainnet profiles load side by side.
pub(crate) fn save_profile(
    home: &std::path::Path,
    name: &str,
    mainnet: bool,
    protected: bool,
) -> stellar_agent_core::profile::schema::Profile {
    use stellar_agent_core::profile::{ProtectionSetting, loader, schema::Profile};
    let url = format!("https://{name}.example/");
    let signer = format!("stellar-agent-signer-{name}");
    let nonce = format!("stellar-agent-nonce-{name}");
    let mut builder = if mainnet {
        Profile::builder_mainnet_named(name, &url, &signer, "default", &nonce, "default")
    } else {
        Profile::builder_testnet_named(name, &signer, "default", &nonce, "default").rpc_url(&url)
    };
    if protected {
        builder = builder.protections(ProtectionSetting::MainnetEquivalent);
    }
    let profile = builder.with_noop_engine().build();
    loader::save_to_dir(name, &profile, &home.join("profiles")).unwrap();
    profile
}

#[test]
#[serial_test::serial]
fn environment_guard_restores_previous_value() {
    let var = "CLI_TEST_ENV_GUARD_RESTORE";
    let previous = std::env::var_os(var);
    {
        let _outer = EnvGuard::set(var.to_owned(), "outer");
        {
            let _inner = EnvGuard::set(var.to_owned(), "inner");
            assert_eq!(std::env::var(var).unwrap(), "inner");
        }
        assert_eq!(std::env::var(var).unwrap(), "outer");
    }
    assert_eq!(std::env::var_os(var), previous);
}

/// Captures one test with explicit child environment overlays.
pub(crate) fn capture_with_env(name: &str, env: &[(&str, &str)]) -> Option<(String, String)> {
    if std::env::var(CHILD).as_deref() == Ok(name) {
        return None;
    }
    let output = child_command(name, env).output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{stdout}\n{stderr}");
    assert!(stdout.contains("1 passed"), "{stdout}");
    Some((stdout, stderr))
}

/// The doubles of the tests that watch the locks while a key loads.
#[allow(
    dead_code,
    reason = "the tests that use it need the mainnet-write or the test-helpers feature"
)]
pub(crate) mod key_wait {
    /// Runs an action at one read of a profile's key, which stands for the time a
    /// keyring asks the owner for a password.
    pub(crate) struct KeyWait {
        armed: std::sync::Arc<std::sync::atomic::AtomicBool>,
        fired: std::sync::Arc<std::sync::atomic::AtomicBool>,
        _store: stellar_agent_test_support::keyring_mock::DefaultStoreGuard,
    }

    impl KeyWait {
        /// Hooks the reads of `key` in the installed keyring store. `action` runs
        /// at the first read after the returned arming closure runs, and once only.
        pub(crate) fn install(
            key: &stellar_agent_core::profile::schema::KeyringEntryRef,
            action: impl Fn() + Send + Sync + 'static,
        ) -> Self {
            use std::sync::atomic::{AtomicBool, Ordering};
            let armed = std::sync::Arc::new(AtomicBool::new(false));
            let fired = std::sync::Arc::new(AtomicBool::new(false));
            let (hook_armed, hook_fired) = (armed.clone(), fired.clone());
            let hook = stellar_agent_test_support::keyring_mock::ReadHook::new(
                &key.service,
                &key.account,
                std::sync::Arc::new(move || {
                    if hook_armed.swap(false, Ordering::SeqCst) {
                        action();
                        hook_fired.store(true, Ordering::SeqCst);
                    }
                }),
            );
            let store = stellar_agent_test_support::keyring_mock::hook_reads(vec![hook]).unwrap();
            Self {
                armed,
                fired,
                _store: store,
            }
        }

        /// The closure that arms the action for the next read.
        pub(crate) fn arm(&self) -> impl Fn() + 'static {
            let armed = self.armed.clone();
            move || armed.store(true, std::sync::atomic::Ordering::SeqCst)
        }

        /// Whether the action ran to its end.
        pub(crate) fn fired(&self) -> bool {
            self.fired.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    /// Asserts that no command holds the policy guard or the approval store at
    /// `store_path`: another process can take both.
    pub(crate) fn assert_locks_free(
        name: &str,
        profile: &stellar_agent_core::profile::schema::Profile,
        store_path: &std::path::Path,
    ) {
        drop(
            stellar_agent_core::policy::state_lock::WindowStoreLock::acquire_for(
                &stellar_agent_core::profile::schema::default_policy_window_state_path_for(name),
                &profile.policy_window_state_key_id,
            )
            .expect("the policy guard is free"),
        );
        assert_store_free(store_path);
    }

    /// Asserts that another process can take the approval store at `store_path`.
    pub(crate) fn assert_store_free(store_path: &std::path::Path) {
        drop(
            stellar_agent_core::approval::PendingApprovalStore::open(store_path.to_owned())
                .expect("the approval store is free"),
        );
    }

    /// Shortens the lifetime of the stored entry `nonce` by one millisecond, so its
    /// terms are no longer the shown ones and the entry stays live.
    pub(crate) fn change_entry(store_path: &std::path::Path, nonce: &str) {
        stellar_agent_core::approval::fixtures::edit_inbox_row(store_path, nonce, |row| {
            let expires = row["expires_at_unix_ms"].as_integer().unwrap();
            row["expires_at_unix_ms"] = (expires - 1).into();
        });
    }
}

/// A child process that is killed and reaped when the guard drops, so a
/// panic on any path leaves no child running.
pub(crate) struct ChildGuard(pub(crate) std::process::Child);

impl ChildGuard {
    /// Kills and reaps the child; a child that already exits is reaped only.
    fn stop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Captures one test like [`capture`], ending the child at `deadline`.
///
/// A child still running at the deadline is killed, and the call fails with
/// the elapsed time and the output captured so far.
pub(crate) fn capture_within(
    name: &str,
    deadline: std::time::Duration,
) -> Option<(String, String)> {
    use std::io::Read as _;
    if std::env::var(CHILD).as_deref() == Ok(name) {
        return None;
    }
    let started = std::time::Instant::now();
    let mut child = ChildGuard(
        child_command(name, &[])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let drain = |mut pipe: Box<dyn std::io::Read + Send>| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            pipe.read_to_end(&mut bytes).unwrap();
            String::from_utf8_lossy(&bytes).into_owned()
        })
    };
    let stdout = drain(Box::new(child.0.stdout.take().unwrap()));
    let stderr = drain(Box::new(child.0.stderr.take().unwrap()));
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break Some(status);
        }
        if started.elapsed() >= deadline {
            child.stop();
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    let (stdout, stderr) = (stdout.join().unwrap(), stderr.join().unwrap());
    assert!(
        status.is_some(),
        "the child runs past {deadline:?}; {:?} elapse before it stops\n{stdout}\n{stderr}",
        started.elapsed()
    );
    assert!(status.unwrap().success(), "{stdout}\n{stderr}");
    assert!(stdout.contains("1 passed"), "{stdout}");
    Some((stdout, stderr))
}

/// Asserts one stdout envelope and exactly one localhost URL line on stderr.
pub(crate) fn assert_url_output(stdout: &str, stderr: &str) {
    assert!(
        !stdout.contains("http://"),
        "URL stays off stdout: {stdout}"
    );
    let lines: Vec<_> = stderr
        .lines()
        .filter(|line| line.starts_with("Open this URL in your browser: "))
        .collect();
    assert_eq!(lines.len(), 1, "one URL line: {stderr}");
    assert!(lines[0].contains("http://localhost:"), "{stderr}");
    let payload: Vec<_> = stdout
        .lines()
        .filter(|line| {
            !line.trim().is_empty()
                && *line != "running 1 test"
                && *line != "."
                && !line.starts_with("test result: ok.")
        })
        .collect();
    assert_eq!(payload.len(), 1, "one envelope: {stdout}");
    let envelope: serde_json::Value =
        serde_json::from_str(payload[0]).expect("stdout is one JSON envelope");
    assert!(envelope.get("ok").is_some());
}
