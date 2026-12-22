// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! The compiled binary, on the paths that finish before it contacts the
//! metadata service. Everything later is tested through the library in
//! `pipeline.rs`, because the binary always uses the real metadata service.

use std::process::Command;

fn run(args: &[&str]) -> (Option<i32>, Vec<u8>, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_eic_run_authorized_keys"))
        .args(args)
        .output()
        .unwrap();
    (
        output.status.code(),
        output.stdout,
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn a_wrong_argument_count_exits_1_and_logs_its_message_to_stderr_in_verbose_mode() {
    let (code, stdout, stderr) = run(&["-verbose", "ec2-user"]);
    assert_eq!(code, Some(1));
    assert!(stdout.is_empty());
    assert_eq!(
        stderr,
        "Unable to run EC2 Instance Connect: insufficient args provided. Please check your sshd configuration.\n"
    );
}

#[test]
fn an_md5_fingerprint_exits_1_with_nothing_on_stdout() {
    let (code, stdout, stderr) = run(&["-verbose", "ec2-user", "MD5:78:cc:45:46"]);
    assert_eq!(code, Some(1));
    assert!(stdout.is_empty());
    assert!(stderr.starts_with("EC2 Instance Connect received an unsupported fingerprint format"));
}

#[test]
fn without_verbose_nothing_reaches_stdout_or_stderr() {
    let (code, stdout, stderr) = run(&["ec2-user"]);
    assert_eq!(code, Some(1));
    assert!(stdout.is_empty());
    assert!(stderr.is_empty(), "stderr: {stderr}");
}
