//! Process-role selection and initialization through copied executables.

#![allow(clippy::expect_used, clippy::unwrap_used, reason = "test assertions")]

use std::path::PathBuf;
use std::process::{Child, Command, Output};
use std::time::Duration;

use serial_test::serial;

pub(super) struct Binary {
    pub(super) home: stellar_agent_test_support::sandbox::StateSandbox,
    path: PathBuf,
}

impl Binary {
    pub(super) fn new(name: &str) -> Self {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("isolated home");
        stellar_agent_test_support::sandbox::require_isolated_executable(std::path::Path::new(
            env!("CARGO_BIN_EXE_stellar-agent"),
        ))
        .expect("isolated executable before copying");
        let path = home
            .path()
            .join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
        std::fs::copy(env!("CARGO_BIN_EXE_stellar-agent"), &path).expect("copy executable");
        Self { home, path }
    }

    pub(super) fn command(&self, args: &[&str]) -> Command {
        let mut command =
            stellar_agent_test_support::cli_child::cli_command(&self.path, self.home.path())
                .expect("isolated CLI child");
        command.args(args);
        self.isolate(&mut command);
        command
    }

    /// Runs the copy with `args` on a main thread whose stack is at most
    /// [`MAIN_STACK_KIB`].
    ///
    /// On Windows the main thread gets the stack the executable's PE header
    /// reserves, and the run first checks that the reserve is at most that
    /// size. On Unix a shell lowers the stack limit and then executes the
    /// copy; a limit it cannot set fails the run. The shell's exec meets the same busy-file window as a direct
    /// start, so a run whose exec reports a busy text file is retried as
    /// [`Self::retry_start`] retries, at most 50 tries, 20 ms apart.
    fn run_on_small_main_stack(&self, args: &[&str]) -> Output {
        #[cfg(unix)]
        {
            let mut attempts = 0;
            loop {
                attempts += 1;
                let mut command = Command::new("sh");
                command
                    .arg("-c")
                    .arg(format!("ulimit -s {MAIN_STACK_KIB} && exec \"$0\" \"$@\""))
                    .arg(&self.path)
                    .args(args);
                self.isolate(&mut command);
                let output = command.output().expect("shell runs");
                let busy = output.stdout.is_empty()
                    && String::from_utf8_lossy(&output.stderr).contains("Text file busy");
                if !busy || attempts >= 50 {
                    return output;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        #[cfg(windows)]
        {
            let reserve = pe_stack_reserve(&std::fs::read(&self.path).expect("read the copy"));
            assert!(
                reserve <= u64::from(MAIN_STACK_KIB) * 1024,
                "the executable reserves {reserve} bytes for its main thread"
            );
            let mut command =
                stellar_agent_test_support::cli_child::cli_command(&self.path, self.home.path())
                    .expect("isolated CLI child");
            command.args(args);
            self.isolate(&mut command);
            Self::output(&mut command).expect("copied executable runs")
        }
    }

    /// Points the command at the scratch home and the test keyring.
    fn isolate(&self, command: &mut Command) {
        stellar_agent_test_support::cli_child::filter_wallet_environment(command);
        command
            .current_dir(self.home.path())
            .env("STELLAR_AGENT_HOME", self.home.path())
            .env(
                "STELLAR_AGENT_TEST_INIT_TRACE",
                self.home.path().join("trace"),
            )
            .env_remove("STELLAR_AGENT_PROFILE")
            .env_remove("RUST_LOG")
            .env("STELLAR_AGENT_LOG", "error")
            .env("STELLAR_AGENT_KEYRING_BACKEND", "headless-env")
            .env(
                "STELLAR_AGENT_HEADLESS_KEYRING_KEY",
                "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
            );
    }

    fn retry_start<T>(mut start: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
        // Forks can retain the copy's write handle until exec; only ExecutableFileBusy retries,
        // at most 50 tries, 20 ms apart.
        let mut attempts = 0;
        loop {
            attempts += 1;
            match start() {
                Err(error)
                    if error.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 50 =>
                {
                    std::thread::sleep(Duration::from_millis(20));
                }
                result => return result,
            }
        }
    }

    pub(super) fn spawn(command: &mut Command) -> std::io::Result<Child> {
        Self::retry_start(|| command.spawn())
    }

    pub(super) fn output(command: &mut Command) -> std::io::Result<Output> {
        Self::retry_start(|| command.output())
    }

    fn run(&self, args: &[&str]) -> Output {
        Self::output(&mut self.command(args)).expect("copied executable runs")
    }
}

#[test]
fn start_retries_only_executable_file_busy() {
    use std::io::ErrorKind;

    let mut attempts = 0;
    let started = std::time::Instant::now();
    Binary::retry_start(|| {
        attempts += 1;
        if attempts == 1 {
            Err(ErrorKind::ExecutableFileBusy.into())
        } else {
            Ok(())
        }
    })
    .expect("busy executable becomes runnable");
    assert_eq!(attempts, 2);
    assert!(started.elapsed() >= Duration::from_millis(20));

    for kind in [
        ErrorKind::PermissionDenied,
        ErrorKind::NotFound,
        ErrorKind::Interrupted,
        ErrorKind::WouldBlock,
        ErrorKind::ExecutableFileBusy,
    ] {
        let mut attempts = 0;
        let result = Binary::retry_start(|| {
            attempts += 1;
            Err::<(), _>(std::io::Error::from(kind))
        });
        assert_eq!(result.expect_err("start fails").kind(), kind);
        assert_eq!(
            attempts,
            if kind == ErrorKind::ExecutableFileBusy {
                50
            } else {
                1
            }
        );
    }
}

fn version(output: &Output, name: &str) {
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        text.lines().next(),
        Some(format!("{name} {}", env!("CARGO_PKG_VERSION")).as_str())
    );
    assert!(output.stderr.is_empty(), "{output:?}");
}

#[test]
#[serial]
fn server_name_copy_serves() {
    version(
        &Binary::new("stellar-agent-mcp").run(&["--version"]),
        "stellar-agent-mcp",
    );
}

#[test]
#[serial]
fn renamed_copies_run_the_tool() {
    for name in ["wallet-x", "stellar-agent-mcp-old"] {
        version(&Binary::new(name).run(&["--version"]), "stellar-agent");
    }
}

#[test]
#[serial]
fn mcp_serve_only_as_first_two_args() {
    let binary = Binary::new("wallet-x");
    version(
        &binary.run(&["mcp", "serve", "--version"]),
        "stellar-agent-mcp",
    );
    for (args, code) in [
        (&["pay", "mcp", "serve"][..], "validation.address_invalid"),
        (&["mcp"][..], "validation.usage_error"),
    ] {
        let output = binary.run(args);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let envelope: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("usage envelope");
        assert_eq!(envelope["ok"], false);
        assert_eq!(envelope["error"]["code"], code);
    }
}

/// Main-thread stack, in KiB, that every role must run on: the stack Windows
/// gives the main thread of the executable.
const MAIN_STACK_KIB: u32 = 1024;

/// The main-thread stack reserve, in bytes, that the PE image `image`
/// declares.
///
/// The file offset of the `PE\0\0` signature sits at `0x3C`. The optional
/// header follows the signature and the 20-byte COFF header and holds
/// `SizeOfStackReserve` at offset 72: 8 bytes in a PE32+ image (magic
/// `0x20B`), 4 bytes in a PE32 image (magic `0x10B`).
fn pe_stack_reserve(image: &[u8]) -> u64 {
    let field = |at: usize, len: usize| {
        image
            .get(at..at + len)
            .expect("the image holds the PE header field")
    };
    let signature = usize::try_from(u32::from_le_bytes(
        field(0x3C, 4).try_into().expect("4 bytes"),
    ))
    .expect("signature offset fits usize");
    assert_eq!(field(signature, 4), b"PE\0\0", "PE signature");
    let optional = signature + 4 + 20;
    let magic = u16::from_le_bytes(field(optional, 2).try_into().expect("2 bytes"));
    assert!(
        magic == 0x20B || magic == 0x10B,
        "optional header magic {magic:#x}"
    );
    if magic == 0x20B {
        u64::from_le_bytes(field(optional + 72, 8).try_into().expect("8 bytes"))
    } else {
        u64::from(u32::from_le_bytes(
            field(optional + 72, 4).try_into().expect("4 bytes"),
        ))
    }
}

#[test]
fn pe_stack_reserve_reads_both_optional_header_forms() {
    let image = |magic: u16, reserve: &[u8]| {
        let signature = 0x80_usize;
        let optional = signature + 24;
        let mut image = vec![0_u8; optional + 72 + 8];
        image[0x3C..0x40].copy_from_slice(&u32::try_from(signature).unwrap().to_le_bytes());
        image[signature..signature + 4].copy_from_slice(b"PE\0\0");
        image[optional..optional + 2].copy_from_slice(&magic.to_le_bytes());
        image[optional + 72..optional + 72 + reserve.len()].copy_from_slice(reserve);
        image
    };
    assert_eq!(
        pe_stack_reserve(&image(0x20B, &0x0010_0000_u64.to_le_bytes())),
        0x0010_0000
    );
    assert_eq!(
        pe_stack_reserve(&image(0x10B, &0x0020_0000_u32.to_le_bytes())),
        0x0020_0000
    );
    let mut unsigned = image(0x20B, &[0; 8]);
    unsigned[0x80] = b'X';
    assert!(std::panic::catch_unwind(|| pe_stack_reserve(&unsigned)).is_err());
    assert!(std::panic::catch_unwind(|| pe_stack_reserve(&[0; 0x40])).is_err());
}

#[test]
#[serial]
fn every_role_runs_on_a_windows_sized_main_stack() {
    for (name, args, display_name) in [
        ("stellar-agent", &["--version"][..], "stellar-agent"),
        (
            "wallet-x",
            &["mcp", "serve", "--version"][..],
            "stellar-agent-mcp",
        ),
        ("stellar-agent-mcp", &["--version"][..], "stellar-agent-mcp"),
    ] {
        version(
            &Binary::new(name).run_on_small_main_stack(args),
            display_name,
        );
    }
}

fn usage(name: &str, args: &[&str], display_name: &str) {
    let output = Binary::new(name).run(args);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .lines()
            .any(|line| line == format!("Usage: {display_name} [OPTIONS]")),
        "{output:?}"
    );
}

#[test]
#[serial]
fn mcp_serve_usage_names_the_subcommand() {
    usage(
        "wallet-x",
        &["mcp", "serve", "--bogus"],
        "stellar-agent mcp serve",
    );
}

#[test]
#[serial]
fn server_name_usage_is_unchanged() {
    usage("stellar-agent-mcp", &["--bogus"], "stellar-agent-mcp");
}

#[test]
#[serial]
fn mcp_serve_forwards_profile() {
    let binary = Binary::new("wallet-x");
    for flag in [true, false] {
        let mut command = binary.command(&["mcp", "serve"]);
        let origin = if flag {
            command.args(["--profile", "missing-profile"]);
            "--profile"
        } else {
            command.env("STELLAR_AGENT_PROFILE", "missing-profile");
            "STELLAR_AGENT_PROFILE"
        };
        let output = Binary::output(&mut command).expect("profile refusal");
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(origin), "{stderr}");
        assert!(stderr.contains("has no profile file"), "{stderr}");
    }
}

#[test]
#[serial]
fn mcp_profile_refusal_precedes_keyring_initialization() {
    use stellar_agent_core::profile::{Profile, ProtectionSetting, loader};
    for (executable, prefix) in [
        ("stellar-agent-mcp", &[][..]),
        ("wallet-x", &["mcp", "serve"][..]),
    ] {
        for case in [
            "missing",
            "malformed",
            "schema",
            "implicit",
            "disabled",
            "copied",
            "overlay",
            "key-scope",
        ] {
            let binary = Binary::new(executable);
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(binary.home.path());
            let directory = binary.home.path().join("profiles");
            std::fs::create_dir_all(&directory).unwrap();
            let mut profile = (if case == "key-scope" {
                Profile::builder_mainnet_named(
                    "entry",
                    "https://rpc.example.invalid",
                    "s",
                    "a",
                    "n",
                    "a",
                )
            } else {
                Profile::builder_testnet_named(
                    if case == "copied" { "other" } else { "entry" },
                    "s",
                    "a",
                    "n",
                    "a",
                )
            })
            .protections(if matches!(case, "implicit" | "key-scope") {
                ProtectionSetting::MainnetEquivalent
            } else {
                ProtectionSetting::Standard
            })
            .with_noop_engine()
            .build();
            profile.mcp_disabled = case == "disabled";
            if case == "key-scope" {
                let mut sibling = Profile::builder_testnet_named("sibling", "ss", "a", "nn", "a")
                    .with_noop_engine()
                    .build();
                sibling.attestation_key_id = profile.attestation_key_id.clone();
                loader::save_to_dir("sibling", &sibling, &directory).unwrap();
            }
            match case {
                "missing" => {}
                "malformed" => std::fs::write(directory.join("entry.toml"), "not = [toml").unwrap(),
                "schema" => std::fs::write(directory.join("entry.toml"), "version = 999").unwrap(),
                _ => {
                    loader::save_to_dir("entry", &profile, &directory).unwrap();
                }
            }
            let mut command = binary.command(prefix);
            command.env("STELLAR_AGENT_LOG_FORMAT", "json");
            if case == "overlay" {
                command.env("STELLAR_AGENT_CHAIN_ID", "stellar:mainnet");
            }
            if case == "implicit" {
                command.env("STELLAR_AGENT_PROFILE", "entry");
            } else {
                command.args(["--profile", "entry"]);
            }
            let output = Binary::output(&mut command).unwrap();
            assert_eq!(output.status.code(), Some(1), "{case}: {output:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            let expected = match case {
                "missing" => "validation.profile_not_found",
                "implicit" => "profile.protected_requires_explicit_profile",
                "disabled" => "mcp.disabled_per_profile",
                "copied" => "profile.name_mismatch",
                "overlay" => "profile.non_overlayable_field",
                "key-scope" => "profile.key_scope_conflict",
                _ => "validation.config_invalid",
            };
            let codes: Vec<_> = stderr
                .lines()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                .filter_map(|event| event["fields"]["code"].as_str().map(str::to_owned))
                .collect();
            assert_eq!(codes, [expected], "{case}: {stderr}");
            let trace = std::fs::read_to_string(binary.home.path().join("trace")).unwrap();
            assert_eq!(
                trace
                    .lines()
                    .filter(|line| *line == "startup:keyring-init")
                    .count(),
                0,
                "{case}: {trace}"
            );
            for path in [
                "headless-keyring",
                "policy",
                "approvals",
                "operations",
                "toolsets",
                "spent",
            ] {
                assert!(!binary.home.path().join(path).exists(), "{case}: {path}");
            }
        }
        let binary = Binary::new(executable);
        let (responses, _) = super::unified_protocol::session_with_command(
            binary.command(prefix),
            "stellar_sep43_get_network",
        );
        assert_ne!(responses[2]["result"]["isError"], true);
        let trace = std::fs::read_to_string(binary.home.path().join("trace")).unwrap();
        assert_eq!(
            trace
                .lines()
                .filter(|line| *line == "startup:keyring-init")
                .count(),
            1
        );
        let events: Vec<_> = trace.lines().collect();
        assert!(
            events
                .iter()
                .position(|event| *event == "startup:configuration-admitted")
                .unwrap()
                < events
                    .iter()
                    .position(|event| *event == "startup:keyring-init")
                    .unwrap(),
            "{trace}"
        );
    }
}

#[test]
#[serial]
fn unavailable_backend_preserves_noop_read_only_startup() {
    for (executable, prefix) in [
        ("stellar-agent-mcp", &[][..]),
        ("wallet-x", &["mcp", "serve"][..]),
    ] {
        let binary = Binary::new(executable);
        let mut command = binary.command(prefix);
        command
            .env("STELLAR_AGENT_KEYRING_BACKEND", "unavailable-backend")
            .env("STELLAR_AGENT_LOG", "warn");
        let (responses, stderr) =
            super::unified_protocol::session_with_command(command, "stellar_sep43_get_network");
        assert!(
            stderr.contains("platform keyring store unavailable"),
            "{stderr}"
        );
        assert!(stderr.contains("commit nonce"), "{stderr}");
        assert_ne!(responses[2]["result"]["isError"], true);
        assert!(responses[2].get("error").is_none());
        let trace = std::fs::read_to_string(binary.home.path().join("trace")).unwrap();
        // The process attempt fails, then Noop construction retries through
        // ensure_platform_keyring_store. Both real attempts follow admission.
        assert_eq!(
            trace
                .lines()
                .filter(|line| *line == "startup:keyring-init")
                .count(),
            2
        );
        let events: Vec<_> = trace.lines().collect();
        let admitted = events
            .iter()
            .position(|event| *event == "startup:configuration-admitted")
            .unwrap();
        assert!(
            events
                .iter()
                .enumerate()
                .filter(|(_, event)| **event == "startup:keyring-init")
                .all(|(index, _)| admitted < index)
        );
    }
}

#[test]
#[serial]
fn init_once_per_route() {
    // A newly added, uninstrumented boundary must not evade the runtime trace.
    let cli = include_str!("../../src/main.rs");
    let entry = include_str!("../../../stellar-agent-mcp/src/entry.rs");
    for source in [cli, entry] {
        assert_eq!(source.matches("Builder::new_multi_thread()").count(), 1);
        assert_eq!(source.matches("observability::init_subscriber(").count(), 1);
        assert!(
            !source.contains("set_hook("),
            "panic hooks belong to observability"
        );
    }
    assert_eq!(cli.matches("process_hardening::harden_process").count(), 1);
    for (name, args, server) in [
        ("stellar-agent-mcp", &[][..], true),
        ("wallet-x", &["mcp", "serve"][..], true),
        ("wallet-x", &["--version"][..], false),
    ] {
        let binary = Binary::new(name);
        let stderr = if server {
            super::unified_protocol::session(&binary, args).1
        } else {
            let output = binary.run(args);
            assert!(output.status.success(), "{output:?}");
            String::from_utf8(output.stderr).expect("stderr text")
        };
        assert!(!stderr.contains("subscriber init failed"), "{stderr}");
        let trace = std::fs::read_to_string(binary.home.path().join("trace"))
            .expect("initialization trace");
        for boundary in ["runtime", "hardening", "subscriber", "panic-hook"] {
            assert_eq!(
                trace.lines().filter(|line| *line == boundary).count(),
                1,
                "{name} {args:?}: {trace}"
            );
        }
        assert_eq!(
            trace
                .lines()
                .filter(|line| !line.starts_with("tool:") && !line.starts_with("startup:"))
                .count(),
            4,
            "{trace}"
        );
    }
}

/// The server role starts only through the guard that refuses a process that
/// stays dumpable. A failing system call cannot be provoked in the binary.
#[test]
fn the_server_role_starts_behind_the_hardening_guard() {
    stellar_agent_test_support::source_order::assert_calls_in_order(
        "main.rs",
        include_str!("../../src/main.rs"),
        "fn main()",
        &[
            "role::Role::Server {",
            "guarded_start(",
            "stellar_agent_mcp::entry::harden_process,",
            "process_hardening::report_server_refusal(&mut std::io::stderr(), errno)",
            "run_server_process(",
            "role::Role::Tool =>",
        ],
    );
}

#[test]
#[serial]
fn server_hardening_precedes_runtime() {
    for (name, args) in [
        ("stellar-agent-mcp", &[][..]),
        ("wallet-x", &["mcp", "serve"][..]),
    ] {
        let binary = Binary::new(name);
        let (_, stderr) = super::unified_protocol::session(&binary, args);
        assert!(!stderr.contains("subscriber init failed"), "{stderr}");
        let trace = std::fs::read_to_string(binary.home.path().join("trace"))
            .expect("initialization trace");
        let lines: Vec<&str> = trace.lines().collect();
        let hardening = lines
            .iter()
            .position(|line| *line == "hardening")
            .expect("hardening recorded");
        let runtime = lines
            .iter()
            .position(|line| *line == "runtime")
            .expect("runtime recorded");
        assert!(
            hardening < runtime,
            "{name} {args:?}: hardening must precede runtime so every server thread inherits \
             PR_SET_NO_NEW_PRIVS; trace={trace}"
        );
    }
}
