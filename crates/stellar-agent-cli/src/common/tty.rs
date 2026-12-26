//! Terminal requirements and the line readers for interactive operator
//! prompts. The confirmation codes of operator enrollment, approval
//! credential enrollment and passkey registration are read with echo; seeds
//! and RPC credentials are read without. Mainnet consent reads no terminal.

use std::future::Future;
use std::io::{self, IsTerminal as _, Write};

use zeroize::Zeroizing;

/// Whether stdin and stderr are both terminals, the condition every
/// interactive operator prompt needs.
pub(crate) fn stdin_and_stderr_are_terminals() -> bool {
    let (stdin, stderr) = terminal_streams();
    stdin && stderr
}

/// Whether stdin and stderr are terminals, as the process sees them or as a
/// test reports them.
fn terminal_streams() -> (bool, bool) {
    #[cfg(test)]
    if let Some(streams) = tests::TEST_TTY.get() {
        tests::TEST_TTY_CHECKS.set(tests::TEST_TTY_CHECKS.get() + 1);
        return streams;
    }
    (
        std::io::stdin().is_terminal(),
        std::io::stderr().is_terminal(),
    )
}

/// Reads one line from the process's stdin on a detached thread named
/// `thread_name`; `Ok(None)` at end of input.
///
/// A blocking read cannot be canceled, so the thread is not joined: when
/// the caller stops waiting, the line it may read later goes nowhere.
pub(crate) fn read_line_from_terminal(
    thread_name: &'static str,
) -> impl Future<Output = io::Result<Option<String>>> {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let spawned = std::thread::Builder::new()
        .name(thread_name.to_owned())
        .spawn(move || {
            let mut line = String::new();
            let result = match io::stdin().read_line(&mut line) {
                Ok(0) => Ok(None),
                Ok(_) => Ok(Some(line)),
                Err(error) => Err(error),
            };
            let _ = sender.send(result);
        });
    async move {
        spawned?;
        receiver
            .await
            .map_err(|_| io::Error::other("the terminal reader stopped"))?
    }
}

/// The outcome of a hidden read: the line, or `None` at end of input.
pub(crate) type HiddenLine = io::Result<Option<Zeroizing<String>>>;

/// Writes `prompt` to `out` and reads one line from the terminal without echo;
/// `Ok(None)` at end of input.
///
/// Only the line ending is cut. A terminal that is closed while the line is
/// read yields what was typed so far, which can be the empty line.
pub(crate) fn read_hidden_line(prompt: &str, out: &mut dyn Write) -> HiddenLine {
    read_hidden_line_with(prompt, out, rpassword::read_password)
}

/// [`read_hidden_line`] with the terminal read injected, so a test answers the
/// prompt without a terminal.
pub(crate) fn read_hidden_line_with(
    prompt: &str,
    out: &mut dyn Write,
    read: impl FnOnce() -> io::Result<String>,
) -> HiddenLine {
    out.write_all(prompt.as_bytes())?;
    out.flush()?;
    match read() {
        Ok(line) => Ok(Some(Zeroizing::new(line))),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, reason = "test assertions")]
    use super::*;

    thread_local! {
        /// The terminal state of stdin and stderr that
        /// [`stdin_and_stderr_are_terminals`] reports in place of the real
        /// streams.
        pub(crate) static TEST_TTY: std::cell::Cell<Option<(bool, bool)>> =
            const { std::cell::Cell::new(None) };
        /// How often [`stdin_and_stderr_are_terminals`] answered from
        /// [`TEST_TTY`] on this thread.
        pub(crate) static TEST_TTY_CHECKS: std::cell::Cell<u64> =
            const { std::cell::Cell::new(0) };
    }

    /// Restores the previous terminal state when dropped.
    pub(crate) struct TestTty(Option<(bool, bool)>);

    impl Drop for TestTty {
        fn drop(&mut self) {
            TEST_TTY.set(self.0);
        }
    }

    /// Reports `stdin` and `stderr` as the terminal state until the guard
    /// drops.
    pub(crate) fn test_tty(stdin: bool, stderr: bool) -> TestTty {
        TestTty(TEST_TTY.replace(Some((stdin, stderr))))
    }

    /// How often [`stdin_and_stderr_are_terminals`] answered from the
    /// reported terminal state on this thread.
    #[cfg(feature = "mainnet-write")]
    pub(crate) fn tty_checks_on_this_thread() -> u64 {
        TEST_TTY_CHECKS.get()
    }

    /// A stream that records what was written and whether it was flushed since.
    #[derive(Default)]
    struct Recorded {
        text: Vec<u8>,
        flushed: bool,
    }

    impl Write for Recorded {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.flushed = false;
            self.text.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushed = true;
            Ok(())
        }
    }

    /// Reads `typed` as the terminal reader does, in place of the terminal.
    fn read_typed(typed: &str) -> io::Result<String> {
        rpassword::read_password_with_config(
            rpassword::ConfigBuilder::new()
                .input_data(typed)
                .output_discard()
                .build(),
        )
    }

    /// The prompt is written and flushed before the read. Only the line ending
    /// is cut, and the end of input is no answer.
    #[test]
    fn hidden_line_shows_its_prompt_and_reports_the_end_of_input() {
        const END_OF_INPUT: &str = "\u{4}";
        for (typed, expected) in [
            ("a secret \n", Some("a secret ")),
            ("\n", Some("")),
            (END_OF_INPUT, None),
        ] {
            let mut out = Recorded::default();
            let line = read_hidden_line_with("Secret: ", &mut out, || read_typed(typed)).unwrap();
            assert_eq!(
                line.as_ref().map(|line| line.as_str()),
                expected,
                "{typed:?}"
            );
            assert_eq!(out.text, b"Secret: ");
            assert!(out.flushed);
        }
        let refused = read_hidden_line_with("Secret: ", &mut Recorded::default(), || {
            Err(io::Error::other("no terminal"))
        });
        assert_eq!(refused.unwrap_err().to_string(), "no terminal");
    }

    /// Every check under a reported terminal state is counted, and both
    /// streams must be terminals.
    #[test]
    fn each_reported_check_is_counted() {
        let previous = TEST_TTY.replace(Some((true, false)));
        let before = TEST_TTY_CHECKS.get();
        assert!(!stdin_and_stderr_are_terminals());
        TEST_TTY.set(Some((false, true)));
        assert!(!stdin_and_stderr_are_terminals());
        TEST_TTY.set(Some((true, true)));
        assert!(stdin_and_stderr_are_terminals());
        assert_eq!(TEST_TTY_CHECKS.get() - before, 3);
        TEST_TTY.set(previous);
    }
}
