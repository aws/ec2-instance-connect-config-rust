// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! `eic_run_authorized_keys`: the `sshd` `AuthorizedKeysCommand` for EC2
//! Instance Connect.
//!
//! Sets up the process around [`ec2_instance_connect::run`]: makes it
//! non-dumpable, starts the process timeout, opens the log, and calls `run`
//! with a metadata client and the platform trust store. Then [`finish`]
//! writes standard output once and exits with the result's code.

#![deny(unsafe_code)]

use std::ffi::OsString;
use std::time::Instant;

use ec2_instance_connect::certificate::TrustStore;
use ec2_instance_connect::constants::PROCESS_TIMEOUT;
use ec2_instance_connect::error::Error;
use ec2_instance_connect::imds::ImdsClient;
use ec2_instance_connect::logging::Logger;
use ec2_instance_connect::process::{arm_timeout, finish, make_non_dumpable};
use ec2_instance_connect::run;
use ec2_instance_connect::validation::{platform_signal, verbose_requested};
use rustls_pki_types::UnixTime;

fn main() {
    make_non_dumpable();
    let deadline = Instant::now() + PROCESS_TIMEOUT;
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let verbose = verbose_requested(&args);
    let open_log = move || {
        if verbose {
            Logger::stderr()
        } else {
            Logger::platform()
        }
    };

    // Start the timeout before opening the log.
    let exit = arm_timeout(deadline, open_log).unwrap_or_else(|error| {
        // Only verbose mode logs here.
        if verbose {
            log_error(&mut Logger::stderr(), &error);
        }
        std::process::exit(error.exit_code())
    });
    let mut log = open_log();

    // Drop the client, which zeroizes its token, before the process exits.
    let result = {
        let mut imds = ImdsClient::new(deadline);
        run(
            args,
            &mut imds,
            platform_signal().as_ref(),
            TrustStore::platform,
            UnixTime::now(),
            &mut log,
        )
    };

    finish(&exit, result, &mut std::io::stdout().lock(), &mut log)
}

/// Log the message for a failure to start the timeout.
fn log_error(log: &mut Logger, error: &Error) {
    if let Some(message) = error.log_message() {
        log.log(&message);
    }
}
