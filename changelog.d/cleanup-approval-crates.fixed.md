- The WebAuthn bridge refuses malformed digest pairs before browser authentication, displaying `Error: invalid hex byte` for input such as `1g`. Previously, it accepted the valid hexadecimal prefix of a malformed pair.

- The WebAuthn bridge waits for both listener cancellations before returning a shutdown timeout, releasing their sockets before the caller resumes. Previously, a timeout requested cancellation without waiting for both tasks to stop.
