//! Process hardening that runs before either process role starts another thread.
//!
//! On Linux [`harden_process`] clears the dumpable flag. From then on the kernel refuses a `ptrace`
//! attach from a process without `CAP_SYS_PTRACE` and gives the owner-only entries of `/proc/<pid>`
//! (`environ`, `mem` and the like) to root. Another process of the same user therefore reads
//! neither the memory nor the environment of the CLI, and the kernel writes no core file. This
//! covers the presence wait of a mainnet ceremony and every seed that comes from the environment.
//!
//! `/proc/self/exe` still resolves for the process itself. `/proc/<pid>` keeps the effective user
//! as its owner, which the approval identity reads.
//!
//! The tool role leaves `PR_SET_NO_NEW_PRIVS` unset. Children inherit it across `execve`, and the
//! sandbox helper of the browser that the CLI launches may need the privileges it removes.
//!
//! The flag protects this process only. The shell that exported a variable, and every other process
//! it starts, keeps its own copy. macOS and Windows get no such protection.
//!
//! The server role passes [`stellar_agent_mcp::entry::harden_process`] to [`guarded_start`]. It also
//! sets `PR_SET_NO_NEW_PRIVS`, because the server launches no browser.

use std::io::Write;

use stellar_agent_core::envelope::Envelope;
use stellar_agent_mcp::entry::INVOKED_NAME_ROUTE;

/// Scripts match this code, so both roles report it from here.
const PROCESS_HARDENING_FAILED: &str = "wallet.process_hardening_failed";

/// Marks the process non-dumpable.
///
/// Call it before another thread starts and before any secret is read.
///
/// # Errors
///
/// The `errno` when `prctl` fails, or `0` when the platform reported none. The process stays
/// dumpable then, so no secret may be read.
#[cfg(target_os = "linux")]
pub(crate) fn harden_process() -> Result<(), i32> {
    stellar_agent_core::test_trace::record("hardening");
    stellar_agent_mcp::entry::set_process_flag(stellar_agent_mcp::entry::ProcessFlag::NonDumpable)
}

/// Succeeds without an effect: this target has no such flag.
///
/// # Errors
///
/// None on this target.
#[cfg(not(target_os = "linux"))]
pub(crate) fn harden_process() -> Result<(), i32> {
    stellar_agent_core::test_trace::record("hardening");
    Ok(())
}

/// Runs `start` only after `harden` succeeded, and returns the exit code.
///
/// When `harden` fails, `start` never runs, because a process that cannot protect its memory must
/// read no secret. `report` then receives the `errno`, and the exit code is `1`.
pub(crate) fn guarded_start(
    harden: impl FnOnce() -> Result<(), i32>,
    report: impl FnOnce(i32),
    start: impl FnOnce() -> i32,
) -> i32 {
    match harden() {
        Ok(()) => start(),
        Err(errno) => {
            report(errno);
            1
        }
    }
}

/// Reports the refusal of the tool role as an error envelope on stdout.
pub(crate) fn report_tool_refusal(errno: i32) {
    crate::common::render::render_json(&Envelope::<()>::err_raw(
        PROCESS_HARDENING_FAILED,
        format!(
            "the process could not be made non-dumpable (errno {errno}); the command did not run"
        ),
    ));
}

/// Reports the refusal of the server role on `diagnostics`, which is stderr in production, because
/// stdout belongs to the JSON-RPC transport.
pub(crate) fn report_server_refusal(diagnostics: &mut dyn Write, errno: i32) {
    // The exit code still reports the refusal when stderr is closed.
    let _ = writeln!(
        diagnostics,
        "{INVOKED_NAME_ROUTE}: {PROCESS_HARDENING_FAILED}: the process could not be made \
         non-dumpable (errno {errno}); the server did not start"
    );
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only assertions"
    )]

    use std::cell::Cell;

    use super::*;

    /// A failed hardening renders the refusal, exits 1 and never starts the
    /// command.
    #[test]
    fn a_hardening_failure_stops_before_the_command() {
        crate::common::render::take_rendered_for_test();
        let started = Cell::new(false);

        let code = guarded_start(
            || Err(1),
            report_tool_refusal,
            || {
                started.set(true);
                0
            },
        );

        assert_eq!(code, 1);
        assert!(!started.get(), "the command must not run");
        let rendered = crate::common::render::take_rendered_for_test();
        assert_eq!(rendered.len(), 1, "{rendered:?}");
        assert_eq!(
            rendered[0]["error"]["code"], "wallet.process_hardening_failed",
            "{rendered:?}"
        );
        assert_eq!(
            rendered[0]["error"]["message"],
            "the process could not be made non-dumpable (errno 1); the command did not run"
        );
    }

    /// A failed hardening of the server role writes its one line to the
    /// diagnostics stream, exits 1 and never starts the server.
    #[test]
    fn a_hardening_failure_stops_before_the_server() {
        crate::common::render::take_rendered_for_test();
        let started = Cell::new(false);
        let mut diagnostics = Vec::new();

        let code = guarded_start(
            || Err(1),
            |errno| report_server_refusal(&mut diagnostics, errno),
            || {
                started.set(true);
                0
            },
        );

        assert_eq!(code, 1);
        assert!(!started.get(), "the server must not start");
        assert_eq!(
            String::from_utf8(diagnostics).unwrap(),
            "stellar-agent-mcp: wallet.process_hardening_failed: the process could not be \
             made non-dumpable (errno 1); the server did not start\n"
        );
        assert!(crate::common::render::take_rendered_for_test().is_empty());
    }

    /// A successful hardening runs the command once and returns its exit
    /// code unchanged, rendering nothing of its own.
    #[test]
    fn a_successful_hardening_runs_the_command() {
        crate::common::render::take_rendered_for_test();
        let starts = Cell::new(0_u32);

        let code = guarded_start(
            || Ok(()),
            report_tool_refusal,
            || {
                starts.set(starts.get() + 1);
                7
            },
        );

        assert_eq!(code, 7);
        assert_eq!(starts.get(), 1);
        assert!(crate::common::render::take_rendered_for_test().is_empty());
    }

    /// The variable that makes the test binary run the hardening in the
    /// child process instead of spawning one.
    #[cfg(target_os = "linux")]
    const CHILD_SWITCH: &str = "STELLAR_AGENT_HARDENING_TEST_CHILD";

    /// [`harden_process`] leaves the process non-dumpable, with its own
    /// executable path and its approval identity unchanged. The hardening
    /// runs in a child process of the test binary, so the test runner
    /// itself stays dumpable.
    #[cfg(target_os = "linux")]
    #[test]
    fn harden_process_makes_the_test_process_non_dumpable() {
        const NAME: &str =
            "process_hardening::tests::harden_process_makes_the_test_process_non_dumpable";
        if std::env::var_os(CHILD_SWITCH).is_some() {
            let uid = stellar_agent_core::approval::process_uid_for_attestation().unwrap();
            let exe = std::env::current_exe().unwrap();

            harden_process().expect("prctl must succeed");

            // SAFETY: prctl(2) with PR_GET_DUMPABLE reads the process's own
            // dumpable attribute; it takes no pointer argument.
            #[allow(unsafe_code, reason = "raw prctl syscall; see the SAFETY comment")]
            let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
            assert_eq!(dumpable, 0, "the process must be non-dumpable");
            assert_eq!(std::env::current_exe().unwrap(), exe);
            assert_eq!(
                stellar_agent_core::approval::process_uid_for_attestation().unwrap(),
                uid,
                "the approval identity must not change"
            );
            return;
        }

        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(CHILD_SWITCH, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "child failed:\n{stdout}\n{stderr}");
        assert!(
            stdout.contains("test result: ok. 1 passed"),
            "the child must run exactly this test:\n{stdout}"
        );
    }
}
