// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! The process timeout.
//!
//! Each timeout case runs in a child process with a short deadline.

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use ec2_instance_connect::certificate::TrustStore;
use ec2_instance_connect::constants::TIMEOUT_LOG_GRACE;
use ec2_instance_connect::error::Error;
use ec2_instance_connect::imds::ImdsClient;
use ec2_instance_connect::logging::Logger;
use ec2_instance_connect::process::{arm_timeout, finish};
use ec2_instance_connect::run;
use ec2_instance_connect::validation::NoLocalSignal;
use rustls_pki_types::UnixTime;

const CHILD_VAR: &str = "EIC_TIMEOUT_TEST_CHILD";
const DEADLINE: Duration = Duration::from_millis(300);
/// The deadline of the child that drops its exit handle late.
const LATE_DROP_DEADLINE: Duration = Duration::from_secs(2);
/// How long a parent test waits for its child before it kills it and fails.
const CHILD_LIMIT: Duration = Duration::from_secs(10);
const TIMED_OUT: &str =
    "EC2 Instance Connect timed out after 5 seconds. No keys have been trusted.";
/// The message of a failed write to standard output.
const WRITE_FAILED: &str =
    "EC2 Instance Connect could not write keys to sshd. No keys have been trusted.";
/// What a child prints once `run` has returned `ProcessTimedOut`.
const RUN_TIMED_OUT: &str = "run returned ProcessTimedOut";
/// The variable that names the file a child writes its keys to.
const KEY_OUTPUT: &str = "EIC_TIMEOUT_TEST_KEY_OUTPUT";
/// What `FailAt` prints when a write begins.
const WRITING: &str = "writing";

fn is_child() -> bool {
    std::env::var_os(CHILD_VAR).is_some()
}

/// Run `name` in a child process and return its exit code, stderr, and how
/// long it ran. A piped stdout is held open and never read.
fn run_child(name: &str, stdout: Stdio) -> (Option<i32>, String, Duration) {
    run_child_with_key_output(name, stdout, None)
}

/// Like [`run_child`], and tells the child to write its keys to `key_output`.
fn run_child_with_key_output(
    name: &str,
    stdout: Stdio,
    key_output: Option<&Path>,
) -> (Option<i32>, String, Duration) {
    let start = Instant::now();
    let mut command = Command::new(std::env::current_exe().unwrap());
    if let Some(path) = key_output {
        command.env(KEY_OUTPUT, path);
    }
    let mut child = command
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env(CHILD_VAR, "1")
        .stdout(stdout)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let unread_stdout = child.stdout.take();
    let mut stderr_pipe = child.stderr.take().unwrap();
    let stderr = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = std::io::Read::read_to_string(&mut stderr_pipe, &mut text);
        text
    });
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if start.elapsed() > CHILD_LIMIT {
            let _ = child.kill();
            panic!("{name} still running after {CHILD_LIMIT:?}");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let elapsed = start.elapsed();
    drop(unread_stdout);
    let stderr = stderr.join().unwrap();
    assert!(!stderr.contains("panicked"), "{name} panicked: {stderr}");
    (status.code(), stderr, elapsed)
}

#[test]
fn child_blocks_in_work() {
    if !is_child() {
        return;
    }
    let _exit = arm_timeout(Instant::now() + DEADLINE, Logger::stderr).unwrap();
    std::thread::sleep(Duration::from_secs(30));
}

#[test]
fn child_arms_a_timeout_that_fires_late() {
    if !is_child() {
        return;
    }
    // A deadline already past the grace stands in for a timer that wakes late.
    let deadline = Instant::now().checked_sub(TIMEOUT_LOG_GRACE * 2).unwrap();
    let _exit = arm_timeout(deadline, Logger::stderr).unwrap();
    std::thread::sleep(Duration::from_secs(30));
}

#[test]
fn child_blocks_in_stdout_write() {
    if !is_child() {
        return;
    }
    let _exit = arm_timeout(Instant::now() + DEADLINE, Logger::stderr).unwrap();
    // The parent never reads, so the pipe fills and this write blocks.
    let chunk = vec![b'x'; 1 << 20];
    let mut stdout = std::io::stdout().lock();
    for _ in 0..64 {
        let _ = stdout.write_all(&chunk);
    }
}

#[test]
fn child_blocks_with_stderr_held() {
    if !is_child() {
        return;
    }
    // Holding the lock stalls every write to standard error, the log included.
    let _stderr = std::io::stderr().lock();
    let _exit = arm_timeout(Instant::now() + DEADLINE, Logger::stderr).unwrap();
    std::thread::sleep(Duration::from_secs(30));
}

#[test]
fn child_opens_a_log_that_blocks() {
    if !is_child() {
        return;
    }
    let _exit = arm_timeout(Instant::now() + DEADLINE, || {
        std::thread::sleep(Duration::from_secs(30));
        Logger::stderr()
    })
    .unwrap();
    std::thread::sleep(Duration::from_secs(30));
}

#[test]
fn child_exits_before_the_deadline() {
    if !is_child() {
        return;
    }
    let exit = arm_timeout(Instant::now() + DEADLINE, Logger::stderr).unwrap();
    finish(
        &exit,
        Err(Error::NoKeysVerified),
        &mut std::io::stdout(),
        &mut Logger::stderr(),
    );
}

/// Output that refuses every write.
struct Refused;

impl Write for Refused {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn child_fails_to_write_its_keys() {
    if !is_child() {
        return;
    }
    let exit = arm_timeout(Instant::now() + DEADLINE, Logger::stderr).unwrap();
    finish(
        &exit,
        Ok(b"key\n".to_vec()),
        &mut Refused,
        &mut Logger::stderr(),
    );
}

#[test]
fn child_finishes_with_keys_before_the_deadline() {
    if !is_child() {
        return;
    }
    let exit = arm_timeout(Instant::now() + DEADLINE, Logger::stderr).unwrap();
    let path = std::env::var_os(KEY_OUTPUT).unwrap();
    let mut out = std::fs::File::create(path).unwrap();
    finish(
        &exit,
        Ok(b"key\n".to_vec()),
        &mut out,
        &mut Logger::stderr(),
    );
}

/// Output that fails at a given time.
struct FailAt(Instant);

impl Write for FailAt {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        eprintln!("{WRITING}");
        if let Some(wait) = self.0.checked_duration_since(Instant::now()) {
            std::thread::sleep(wait);
        }
        Err(std::io::ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn child_fails_to_write_after_the_deadline() {
    if !is_child() {
        return;
    }
    // The timeout's own log never opens, so only `finish` could log here.
    let deadline = Instant::now() + DEADLINE;
    let exit = arm_timeout(deadline, || {
        std::thread::sleep(Duration::from_secs(30));
        Logger::stderr()
    })
    .unwrap();
    let mut out = FailAt(deadline + TIMEOUT_LOG_GRACE / 3);
    finish(
        &exit,
        Ok(b"key\n".to_vec()),
        &mut out,
        &mut Logger::stderr(),
    );
}

#[test]
fn child_drops_its_exit_late() {
    if !is_child() {
        return;
    }
    let exit = arm_timeout(Instant::now() + LATE_DROP_DEADLINE, Logger::stderr).unwrap();
    std::thread::sleep(LATE_DROP_DEADLINE * 3 / 4);
    drop(exit);
    std::thread::sleep(Duration::from_secs(30));
}

/// Output written to a file at once, whose flush ends only once the timeout
/// has fired. Once it ends, the flush creates the marker file.
struct FlushOnTimeout(mpsc::Receiver<()>, std::fs::File, PathBuf);

impl Write for FlushOnTimeout {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.1.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let _ = self.0.recv();
        self.1.flush()?;
        std::fs::write(&self.2, b"")
    }
}

/// The marker file `FlushOnTimeout` creates next to the keys file `key_output`.
fn flushed_marker(key_output: &Path) -> PathBuf {
    key_output.with_extension("flushed")
}

/// Does what `main` does when its write to standard output ends after the
/// deadline, while the timeout is still logging.
#[test]
fn child_finishes_its_output_during_the_log_grace() {
    if !is_child() {
        return;
    }
    // Holding the lock stalls the timeout's log, so it waits out the grace.
    let _stderr = std::io::stderr().lock();
    // The timeout opens its log once it has fired.
    let (fired, timeout_fired) = mpsc::channel();
    let exit = arm_timeout(Instant::now() + DEADLINE, move || {
        let _ = fired.send(());
        Logger::stderr()
    })
    .unwrap();
    let path = PathBuf::from(std::env::var_os(KEY_OUTPUT).unwrap());
    let mut out = FlushOnTimeout(
        timeout_fired,
        std::fs::File::create(&path).unwrap(),
        flushed_marker(&path),
    );
    finish(
        &exit,
        Ok(b"key\n".to_vec()),
        &mut out,
        &mut Logger::stderr(),
    );
}

/// Run the pipeline as `main` does, with a metadata client whose deadline is
/// `deadline`.
fn run_until(deadline: Instant) -> Result<Vec<u8>, Error> {
    let mut imds = ImdsClient::with_address("127.0.0.1:9".parse().unwrap(), deadline);
    let args = [
        "ec2-user",
        "SHA256:OJHLkEGa4fOj2r2VdSjJuKjzrdiN3p8GIY2AzvYbBPk",
    ]
    .map(OsString::from)
    .to_vec();
    run(
        args,
        &mut imds,
        &NoLocalSignal,
        || -> TrustStore { unreachable!("the deadline has passed") },
        UnixTime::now(),
        &mut Logger::stderr(),
    )
}

/// Does what `main` does when the deadline passes during `run`: the timeout
/// thread and the pipeline both reach the deadline at once.
#[test]
fn child_reaches_the_deadline_in_run() {
    if !is_child() {
        return;
    }
    let deadline = Instant::now();
    let exit = arm_timeout(deadline, Logger::stderr).unwrap();
    finish(
        &exit,
        run_until(deadline),
        &mut std::io::stdout(),
        &mut Logger::stderr(),
    );
}

/// The pipeline reaches its deadline before the timeout does, and `main`'s
/// exit path leaves the exit to the timeout.
#[test]
fn child_returns_timed_out_before_the_timeout_fires() {
    if !is_child() {
        return;
    }
    let now = Instant::now();
    let exit = arm_timeout(now + DEADLINE, Logger::stderr).unwrap();
    let result = run_until(now);
    assert_eq!(result, Err(Error::ProcessTimedOut));
    eprintln!("{RUN_TIMED_OUT}");
    finish(&exit, result, &mut std::io::stdout(), &mut Logger::stderr());
}

#[test]
fn a_deadline_reached_in_run_logs_the_timeout_message_once() {
    if is_child() {
        return;
    }
    // A race, so repeat it: the message must appear once every time.
    for _ in 0..20 {
        let (code, stderr, _) = run_child("child_reaches_the_deadline_in_run", Stdio::null());
        assert_eq!(code, Some(124), "stderr: {stderr}");
        assert_eq!(stderr.matches(TIMED_OUT).count(), 1, "stderr: {stderr}");
    }
}

#[test]
fn a_run_that_times_out_first_leaves_the_exit_to_the_timeout() {
    if is_child() {
        return;
    }
    let (code, stderr, elapsed) = run_child(
        "child_returns_timed_out_before_the_timeout_fires",
        Stdio::null(),
    );
    assert_eq!(code, Some(124), "stderr: {stderr}");
    assert_eq!(stderr.matches(RUN_TIMED_OUT).count(), 1, "stderr: {stderr}");
    assert_eq!(stderr.matches(TIMED_OUT).count(), 1, "stderr: {stderr}");
    assert!(
        stderr.find(RUN_TIMED_OUT) < stderr.find(TIMED_OUT),
        "stderr: {stderr}"
    );
    assert!(elapsed >= DEADLINE, "took {elapsed:?}");
    assert!(elapsed < Duration::from_secs(3), "took {elapsed:?}");
}

#[test]
fn timeout_exits_124_while_work_is_running() {
    if is_child() {
        return;
    }
    let (code, stderr, elapsed) = run_child("child_blocks_in_work", Stdio::null());
    assert_eq!(code, Some(124));
    assert!(elapsed >= DEADLINE, "took {elapsed:?}");
    assert!(elapsed < Duration::from_secs(3), "took {elapsed:?}");
    assert!(stderr.contains(TIMED_OUT), "stderr: {stderr}");
}

#[test]
fn a_timeout_that_fires_late_still_logs() {
    if is_child() {
        return;
    }
    let (code, stderr, elapsed) = run_child("child_arms_a_timeout_that_fires_late", Stdio::null());
    assert_eq!(code, Some(124));
    assert!(stderr.contains(TIMED_OUT), "stderr: {stderr}");
    assert!(elapsed < Duration::from_secs(3), "took {elapsed:?}");
}

#[test]
fn timeout_exits_124_while_the_stdout_write_is_blocked() {
    if is_child() {
        return;
    }
    // A piped stdout that is never read: the child's write blocks once the
    // pipe buffer is full, holding the stdout lock.
    let (code, stderr, elapsed) = run_child("child_blocks_in_stdout_write", Stdio::piped());
    assert_eq!(code, Some(124));
    assert!(stderr.contains(TIMED_OUT), "stderr: {stderr}");
    assert!(elapsed >= DEADLINE, "took {elapsed:?}");
    assert!(elapsed < Duration::from_secs(3), "took {elapsed:?}");
}

#[test]
fn timeout_exits_124_while_the_log_is_stalled() {
    if is_child() {
        return;
    }
    let (code, stderr, elapsed) = run_child("child_blocks_with_stderr_held", Stdio::null());
    assert_eq!(code, Some(124));
    assert!(!stderr.contains(TIMED_OUT), "stderr: {stderr}");
    assert!(elapsed >= DEADLINE + TIMEOUT_LOG_GRACE, "took {elapsed:?}");
    assert!(elapsed < Duration::from_secs(3), "took {elapsed:?}");
}

#[test]
fn timeout_exits_124_while_the_log_cannot_open() {
    if is_child() {
        return;
    }
    let (code, stderr, elapsed) = run_child("child_opens_a_log_that_blocks", Stdio::null());
    assert_eq!(code, Some(124));
    assert!(!stderr.contains(TIMED_OUT), "stderr: {stderr}");
    assert!(elapsed >= DEADLINE + TIMEOUT_LOG_GRACE, "took {elapsed:?}");
    assert!(elapsed < Duration::from_secs(3), "took {elapsed:?}");
}

#[test]
fn an_exit_before_the_deadline_keeps_its_code() {
    if is_child() {
        return;
    }
    let (code, stderr, _) = run_child("child_exits_before_the_deadline", Stdio::null());
    assert_eq!(code, Some(255), "stderr: {stderr}");
    assert!(!stderr.contains(TIMED_OUT), "stderr: {stderr}");
}

#[test]
fn a_failed_write_exits_255_with_one_message() {
    if is_child() {
        return;
    }
    let (code, stderr, _) = run_child("child_fails_to_write_its_keys", Stdio::null());
    assert_eq!(code, Some(255), "stderr: {stderr}");
    assert_eq!(stderr.matches(WRITE_FAILED).count(), 1, "stderr: {stderr}");
    assert!(!stderr.contains(TIMED_OUT), "stderr: {stderr}");
}

#[test]
fn keys_written_before_the_deadline_exit_0() {
    if is_child() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys");
    let (code, stderr, _) = run_child_with_key_output(
        "child_finishes_with_keys_before_the_deadline",
        Stdio::null(),
        Some(&path),
    );
    assert_eq!(code, Some(0), "stderr: {stderr}");
    assert_eq!(std::fs::read(path).unwrap(), b"key\n");
    assert!(!stderr.contains(TIMED_OUT), "stderr: {stderr}");
}

#[test]
fn a_write_that_fails_after_the_deadline_is_not_logged() {
    if is_child() {
        return;
    }
    let (code, stderr, _) = run_child("child_fails_to_write_after_the_deadline", Stdio::null());
    assert_eq!(code, Some(124), "stderr: {stderr}");
    assert_eq!(stderr.matches(WRITING).count(), 1, "stderr: {stderr}");
    assert!(!stderr.contains(WRITE_FAILED), "stderr: {stderr}");
}

#[test]
fn output_that_ends_after_the_deadline_exits_124() {
    if is_child() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys");
    let (code, stderr, _) = run_child_with_key_output(
        "child_finishes_its_output_during_the_log_grace",
        Stdio::null(),
        Some(&path),
    );
    assert_eq!(code, Some(124), "stderr: {stderr}");
    assert!(!stderr.contains(TIMED_OUT), "stderr: {stderr}");
    assert_eq!(std::fs::read(&path).unwrap(), b"key\n");
    // The delayed flush ended before the exit.
    assert!(flushed_marker(&path).exists());
}

#[test]
fn an_exit_handle_dropped_late_keeps_the_deadline() {
    if is_child() {
        return;
    }
    let (code, _, elapsed) = run_child("child_drops_its_exit_late", Stdio::null());
    assert_eq!(code, Some(124));
    assert!(elapsed >= LATE_DROP_DEADLINE, "took {elapsed:?}");
    assert!(elapsed < LATE_DROP_DEADLINE * 3 / 2, "took {elapsed:?}");
}
