// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! What the binary does to its own process around [`run`](crate::run): keep
//! its memory out of core dumps, enforce the process timeout, which also
//! decides how the process exits, and write the keys to standard output.

use std::io::Write;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Instant;

use crate::constants::TIMEOUT_LOG_GRACE;
use crate::error::{EXIT_SUCCESS, EXIT_TIMEOUT, Error, Result};
use crate::logging::{Logger, Sink};

/// Keep this process's memory, and so the metadata token, out of core dumps
/// and away from debuggers running as the same user.
///
/// Call it first, before the token exists. On Linux this sets the process
/// non-dumpable; elsewhere it does nothing. A failure is ignored: it would
/// only leave the operating system's default in place.
pub fn make_non_dumpable() {
    #[cfg(target_os = "linux")]
    let _ = rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable);
}

/// Start the process timeout, and return the only way to end the process
/// from then on.
///
/// The timeout thread decides every exit. A code from [`ProcessExit::exit`]
/// that it receives before `deadline` ends the process with that code. At
/// `deadline` it instead logs the reason and exits with status 124, whatever
/// the rest of the process is doing, and a code it receives later is ignored.
/// The log is opened with `open_log` and written on a thread of its own, and
/// the exit waits for it until at most [`TIMEOUT_LOG_GRACE`] past `deadline`,
/// so a log that blocks, opening or writing, holds the process no longer.
///
/// The timeout is never cancelled, so it also bounds the final write to
/// standard output. If that write ends after `deadline`, the exit is 124 and
/// `sshd` discards whatever reached the pipe.
///
/// Fails if the timeout thread cannot be started; the caller must then stop.
pub fn arm_timeout(
    deadline: Instant,
    open_log: impl FnOnce() -> Logger + Send + 'static,
) -> Result<ProcessExit> {
    let (exit, codes) = mpsc::channel();
    std::thread::Builder::new()
        .name("timeout".into())
        .spawn(move || {
            while let Some(remaining) = deadline
                .checked_duration_since(Instant::now())
                .filter(|remaining| !remaining.is_zero())
            {
                match codes.recv_timeout(remaining) {
                    Ok(code) if in_time(Instant::now(), deadline) => std::process::exit(code),
                    Ok(_) => break,
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => {
                        std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                    }
                }
            }
            let (logged, wait) = mpsc::channel();
            // If this thread cannot start, `logged` is dropped with it and the
            // wait below ends at once.
            let _ = std::thread::Builder::new()
                .name("timeout-log".into())
                .spawn(move || {
                    if let Some(message) = Error::ProcessTimedOut.log_message() {
                        open_log().log(&message);
                    }
                    let _ = logged.send(());
                });
            let _ = wait.recv_timeout(
                (deadline + TIMEOUT_LOG_GRACE).saturating_duration_since(Instant::now()),
            );
            std::process::exit(EXIT_TIMEOUT);
        })
        // The thread runs unattended until it ends the process.
        .map(|_| ProcessExit { exit, deadline })
        .map_err(|_| Error::ProcessTimeoutNotStarted)
}

/// Whether a code received at `at` still decides the exit.
fn in_time(at: Instant, deadline: Instant) -> bool {
    at < deadline
}

/// Ends the process once [`arm_timeout`] has started the timeout.
pub struct ProcessExit {
    exit: mpsc::Sender<i32>,
    deadline: Instant,
}

impl ProcessExit {
    /// Exit with `code` if the timeout thread receives it before the deadline,
    /// and otherwise with status 124 once the timeout has logged or
    /// [`TIMEOUT_LOG_GRACE`] has passed.
    pub fn exit(&self, code: i32) -> ! {
        let _ = self.exit.send(code);
        wait_for_timeout()
    }
}

/// End the process with what [`run`](crate::run) returned: write the keys to
/// `out` and exit 0, or exit with the error's code. On
/// [`Error::ProcessTimedOut`], wait for the timeout to log and exit 124.
///
/// `log` receives the message of a write that fails before the deadline.
/// `run` has logged every other error, and the timeout logs
/// [`Error::ProcessTimedOut`].
pub fn finish(
    exit: &ProcessExit,
    result: Result<Vec<u8>>,
    out: &mut impl Write,
    log: &mut dyn Sink,
) -> ! {
    match result {
        Ok(keys) => match write_output(out, &keys) {
            Ok(()) => exit.exit(EXIT_SUCCESS),
            Err(error) => {
                log_write_failure(&error, Instant::now(), exit.deadline, log);
                exit.exit(error.exit_code())
            }
        },
        Err(Error::ProcessTimedOut) => wait_for_timeout(),
        Err(error) => exit.exit(error.exit_code()),
    }
}

/// Log the message of a write that failed at `at`, if `at` is before
/// `deadline`.
fn log_write_failure(error: &Error, at: Instant, deadline: Instant, log: &mut dyn Sink) {
    if in_time(at, deadline)
        && let Some(message) = error.log_message()
    {
        log.log(&message);
    }
}

/// Park until the timeout started by [`arm_timeout`] ends the process.
fn wait_for_timeout() -> ! {
    loop {
        std::thread::park();
    }
}

/// Write the keys that [`run`](crate::run) returned, and flush. Nothing else
/// in the program writes to standard output.
///
/// Fails with [`Error::OutputFailed`] if the write or the flush fails. Part of
/// the output may have been written by then; exiting non-zero makes `sshd`
/// discard it.
pub fn write_output(out: &mut impl Write, keys: &[u8]) -> Result<()> {
    out.write_all(keys)
        .and_then(|()| out.flush())
        .map_err(|_| Error::OutputFailed)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_code_decides_the_exit_only_before_the_deadline() {
        let deadline = Instant::now() + Duration::from_secs(60);
        assert!(in_time(deadline - Duration::from_millis(1), deadline));
        assert!(!in_time(deadline, deadline));
        assert!(!in_time(deadline + TIMEOUT_LOG_GRACE / 3, deadline));
    }

    /// The messages logged to it.
    #[derive(Default)]
    struct Lines(Vec<String>);

    impl Sink for Lines {
        fn log(&mut self, message: &str) {
            self.0.push(message.to_owned());
        }

        fn progress(&mut self, _: &str) {}
    }

    #[test]
    fn a_failed_write_is_logged_only_before_the_deadline() {
        let deadline = Instant::now() + Duration::from_secs(60);
        let message = Error::OutputFailed.log_message().unwrap();
        let mut before = Lines::default();
        let early = deadline - Duration::from_millis(1);
        log_write_failure(&Error::OutputFailed, early, deadline, &mut before);
        assert_eq!(before.0, [message]);
        let mut after = Lines::default();
        log_write_failure(&Error::OutputFailed, deadline, deadline, &mut after);
        assert!(after.0.is_empty());
    }
}
