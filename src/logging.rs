// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Platform log sinks and message formatting.
//!
//! Messages go to one destination per run: the platform log, or standard
//! error when the agent runs in verbose mode. The platform log is:
//!
//! - Linux: syslog, facility `authpriv`, priority `info`, over the local
//!   syslog socket.
//! - macOS: the unified log, through the C library's `syslog(3)` at priority
//!   `notice`. macOS records `notice` at the Default level, which the system
//!   keeps; `info` would be recorded at the Info level and discarded.
//! - Other platforms: no sink yet. Messages are dropped.
//!
//! Logging is best-effort. A missing or failing sink changes neither standard
//! output nor the exit code, and no call here can panic.

use std::io::Write;

use crate::validation::sanitize_for_log;

/// Somewhere the pipeline can write log messages.
///
/// [`Logger`] is the implementation the binary uses. The pipeline takes this
/// trait so a caller can collect the messages instead, for example to assert
/// on them.
pub trait Sink {
    /// Log a message: a contract message, a reason line, or the trust anchor
    /// line. Written in every mode.
    fn log(&mut self, message: &str);

    /// Log a progress message. Written only in verbose mode; progress
    /// messages are not part of the log contract.
    fn progress(&mut self, message: &str);
}

/// Where log messages go for this run.
pub struct Logger {
    destination: Destination,
}

enum Destination {
    Platform(platform::Sink),
    Stderr,
}

impl Logger {
    /// A logger writing to the platform log.
    pub fn platform() -> Self {
        Logger {
            destination: Destination::Platform(platform::Sink::open()),
        }
    }

    /// A logger writing to standard error, for verbose mode.
    pub fn stderr() -> Self {
        Logger {
            destination: Destination::Stderr,
        }
    }

    /// Log `message`, ignoring any failure.
    ///
    /// A message containing a control character is dropped rather than
    /// written, so nothing taken from the metadata service can forge a log
    /// line or reach a terminal as an escape sequence. Callers sanitise each
    /// field first; this is the last check before the sink.
    pub fn log(&mut self, message: &str) {
        Sink::log(self, message);
    }
}

impl Sink for Logger {
    fn log(&mut self, message: &str) {
        let Some(message) = sanitize_for_log(message) else {
            return;
        };
        match &mut self.destination {
            Destination::Platform(sink) => sink.write(message),
            Destination::Stderr => {
                // `eprintln!` panics if the write fails; `writeln!` does not.
                let _ = writeln!(std::io::stderr().lock(), "{message}");
            }
        }
    }

    fn progress(&mut self, message: &str) {
        if matches!(self.destination, Destination::Stderr) {
            Sink::log(self, message);
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use syslog::{Facility, Formatter3164, LoggerBackend};

    use crate::constants::LOG_TAG;

    /// A connection to the local syslog socket, if one could be opened.
    pub(super) struct Sink(Option<syslog::Logger<LoggerBackend, Formatter3164>>);

    impl Sink {
        pub(super) fn open() -> Self {
            let formatter = Formatter3164 {
                facility: Facility::LOG_AUTHPRIV,
                hostname: None,
                process: LOG_TAG.to_owned(),
                pid: std::process::id(),
            };
            Sink(syslog::unix(formatter).ok())
        }

        pub(super) fn write(&mut self, message: &str) {
            if let Some(logger) = &mut self.0 {
                let _ = logger.info(message);
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use nix::syslog::{Facility, Priority, Severity, syslog};

    /// The C library's syslog. It needs no connection: the unified log
    /// records the process name and ID with every message.
    pub(super) struct Sink;

    impl Sink {
        pub(super) fn open() -> Self {
            Sink
        }

        pub(super) fn write(&mut self, message: &str) {
            // nix passes the message as an argument to a fixed "%s" format,
            // so a "%" in the message is logged as written.
            let _ = syslog(
                Priority::new(Severity::LOG_NOTICE, Facility::LOG_AUTH),
                message,
            );
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod platform {
    /// No platform log yet. Messages are dropped.
    pub(super) struct Sink;

    impl Sink {
        pub(super) fn open() -> Self {
            Sink
        }

        pub(super) fn write(&mut self, _message: &str) {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_logger_never_fails_or_panics() {
        // With no syslog socket, or with one, logging returns normally.
        let mut logger = Logger::platform();
        logger.log("EC2 Instance Connect platform logger test");
        logger.log("control character \u{1b}[2J dropped");
    }

    #[test]
    fn stderr_logger_never_fails_or_panics() {
        let mut logger = Logger::stderr();
        logger.log("EC2 Instance Connect stderr logger test");
        logger.log("control character \u{0} dropped");
    }

    #[test]
    fn logger_can_move_to_another_thread() {
        fn assert_send<T: Send>() {}
        assert_send::<Logger>();
    }

    #[test]
    fn progress_is_written_only_in_verbose_mode() {
        // Neither call may fail; the platform logger discards progress.
        Logger::platform().progress("EC2 Instance Connect progress test");
        Logger::stderr().progress("EC2 Instance Connect progress test");
    }
}
