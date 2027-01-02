//! Terminal checks and line readers for the prompts to the operator.

use std::future::Future;
use std::io::{self, IsTerminal as _, Write};

use zeroize::Zeroizing;

/// Whether an operator can see a question on stderr and answer it on stdin. The y/n question of
/// `approve` does not use this check and also reads piped input.
pub(crate) fn stdin_and_stderr_are_terminals() -> bool {
    let (stdin, _, stderr) = terminal_streams();
    stdin && stderr
}

/// Whether the operator sees output on stderr, even with redirected input.
pub(crate) fn stderr_is_terminal() -> bool {
    terminal_streams().2
}

/// Both the preview on stderr and the answer on stdout reach terminals.
pub(crate) fn stdout_and_stderr_are_terminals() -> bool {
    let (_, stdout, stderr) = terminal_streams();
    stdout && stderr
}

fn terminal_streams() -> (bool, bool, bool) {
    #[cfg(test)]
    if let Some(streams) = tests::TEST_TTY.get() {
        tests::TEST_TTY_CHECKS.set(tests::TEST_TTY_CHECKS.get() + 1);
        return streams;
    }
    (
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
        std::io::stderr().is_terminal(),
    )
}

/// Reads one line from stdin on its own thread. Returns `None` at end of input.
///
/// A blocking read cannot be canceled, so the thread is never joined. If the caller stops waiting,
/// a line that arrives later is dropped.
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

/// The line, or `None` at end of input.
pub(crate) type HiddenLine = io::Result<Option<Zeroizing<String>>>;

/// Writes `prompt` and reads one line without echo. Returns `None` at end of input.
///
/// A terminal that closes during the read yields what was typed so far, which can be an empty line.
pub(crate) fn read_hidden_line(prompt: &str, out: &mut dyn Write) -> HiddenLine {
    read_hidden_line_with(prompt, out, rpassword::read_password)
}

/// [`read_hidden_line`] with an injected read, so that a test needs no terminal.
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
        /// The terminal state of stdin, stdout, and stderr that
        /// [`terminal_streams`] reports in place of the real
        /// streams.
        pub(super) static TEST_TTY: std::cell::Cell<Option<(bool, bool, bool)>> =
            const { std::cell::Cell::new(None) };
        /// How often [`terminal_streams`] answered from
        /// [`TEST_TTY`] on this thread.
        pub(crate) static TEST_TTY_CHECKS: std::cell::Cell<u64> =
            const { std::cell::Cell::new(0) };
    }

    /// Restores the previous terminal state when dropped.
    pub(crate) struct TestTty(Option<(bool, bool, bool)>);

    impl Drop for TestTty {
        fn drop(&mut self) {
            TEST_TTY.set(self.0);
        }
    }

    /// Treats stdout like stderr until the guard drops.
    pub(crate) fn test_tty(stdin: bool, stderr: bool) -> TestTty {
        test_tty_streams(stdin, stderr, stderr)
    }

    /// Sets each stream independently to model redirected output.
    pub(crate) fn test_tty_streams(stdin: bool, stdout: bool, stderr: bool) -> TestTty {
        TestTty(TEST_TTY.replace(Some((stdin, stdout, stderr))))
    }

    #[test]
    fn both_output_streams_must_be_terminals() {
        for (stdout, stderr, expected) in [
            (false, false, false),
            (false, true, false),
            (true, false, false),
            (true, true, true),
        ] {
            let _tty = test_tty_streams(!stdout, stdout, stderr);
            assert_eq!(stdout_and_stderr_are_terminals(), expected);
        }
    }

    /// How often [`terminal_streams`] answered from the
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
        let _tty = test_tty(true, false);
        let before = TEST_TTY_CHECKS.get();
        assert!(!stdin_and_stderr_are_terminals());
        let _tty = test_tty(false, true);
        assert!(!stdin_and_stderr_are_terminals());
        let _tty = test_tty(true, true);
        assert!(stdin_and_stderr_are_terminals());
        assert_eq!(TEST_TTY_CHECKS.get() - before, 3);
    }
}
