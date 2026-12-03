//! The frame inside the seal: what the drain parses after opening a message.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut frame = hopmail_core::secret::SecretVec::with_capacity(data.len());
    frame.extend_from_slice(data);
    let _ = hopmail_core::seal::parse_frame(&frame);
});
