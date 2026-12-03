//! The PROXY protocol header (v1 and v2), read before anything else on a connection.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;

fn rt() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
    })
}

fuzz_target!(|data: &[u8]| {
    let mut r = data;
    let _ = rt().block_on(hopmail_relay::proxy_protocol::read_header(&mut r));
});
