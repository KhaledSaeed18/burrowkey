#![no_main]

use burrowkey_core::fs::SimWorld;
use burrowkey_core::keys::decode_kit_code;
use burrowkey_core::local::{LocalTree, HWM, PENDING, SECRET_KEY_SEALED};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(code) = std::str::from_utf8(data) {
        let _ = decode_kit_code(code, &[0x01; 16], 0);
    }
    let world = SimWorld::new(0);
    for name in [HWM, PENDING, SECRET_KEY_SEALED] {
        world.tamper_write("local", name, data);
    }
    let store = world.storage("local");
    let local = LocalTree::new(&store);
    let _ = local.hwm();
    let _ = local.pending();
    let _ = local.sealed(SECRET_KEY_SEALED);
});
