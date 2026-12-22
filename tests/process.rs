// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Process hardening.
//!
//! The check runs in a child process, so the test runner itself stays dumpable.

#![cfg(target_os = "linux")]

use std::process::Command;

use ec2_instance_connect::process::make_non_dumpable;
use rustix::process::{DumpableBehavior, dumpable_behavior};

const CHILD_VAR: &str = "EIC_PROCESS_TEST_CHILD";

#[test]
fn child_makes_itself_non_dumpable() {
    if std::env::var_os(CHILD_VAR).is_none() {
        return;
    }
    assert_eq!(dumpable_behavior().unwrap(), DumpableBehavior::Dumpable);
    make_non_dumpable();
    assert_eq!(dumpable_behavior().unwrap(), DumpableBehavior::NotDumpable);
}

#[test]
fn make_non_dumpable_makes_the_process_non_dumpable() {
    if std::env::var_os(CHILD_VAR).is_some() {
        return;
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_makes_itself_non_dumpable", "--nocapture"])
        .env(CHILD_VAR, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("1 passed"),
        "the child test did not run: {stdout}"
    );
}
