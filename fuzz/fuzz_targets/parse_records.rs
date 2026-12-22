// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Fuzz the active-keys record parser with arbitrary bytes.
//!
//! From the repository root, run `fuzz/seed.sh` first, then
//! `cargo +nightly fuzz run parse_records`.

#![no_main]

use ec2_instance_connect::parser::parse_records;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(records) = parse_records(data) {
        // Every well-formed record's signed data ends with its key line.
        for record in records.into_iter().flatten() {
            assert!(
                record
                    .signed_data
                    .ends_with(format!("{}\n", record.key).as_bytes())
            );
        }
    }
});
