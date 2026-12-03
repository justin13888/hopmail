//! Frames on the link, as each side decodes them from its (authenticated) peer.
#![no_main]

use hopmail_core::link::{Request, StatusAck, Verdict};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(Request::Status(s)) = serde_json::from_slice::<Request>(data) {
        // The drain's lookups over a status.
        for &(e, from, _) in s.open.iter().take(16) {
            let _ = s.is_open(hopmail_core::link::Seq { epoch: e, n: from });
        }
    }
    let _ = serde_json::from_slice::<Verdict>(data);
    let _ = serde_json::from_slice::<StatusAck>(data);
});
