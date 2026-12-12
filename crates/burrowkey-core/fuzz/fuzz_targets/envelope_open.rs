#![no_main]

use burrowkey_core::envelope::{
    check_manifest_file_len, check_object_file_len, open_manifest, open_object,
    parse_manifest_file_name, parse_object_path, ManifestId, ManifestPrefix, ObjectPrefix,
};
use burrowkey_core::keys::{manifest_root, object_root, VaultKey};
use libfuzzer_sys::fuzz_target;

const VAULT_ID: [u8; 16] = [0x01; 16];

fuzz_target!(|data: &[u8]| {
    if let Ok(name) = std::str::from_utf8(data) {
        let _ = parse_object_path(name);
        let _ = parse_manifest_file_name(name);
    }
    let _ = check_object_file_len(data.len() as u64);
    let _ = check_manifest_file_len(data.len() as u64);
    let vk = VaultKey::from_bytes(&[0x11; 32]);

    // The epoch, device and generation are taken from the prefix itself, so
    // every check before the key work passes and the tag decides.
    if let Ok(p) = ObjectPrefix::parse(data) {
        let root = object_root(&vk, &VAULT_ID, p.epoch);
        assert!(open_object(&root, &VAULT_ID, p.epoch, data).is_err());
    }
    if let Ok(p) = ManifestPrefix::parse(data) {
        let root = manifest_root(&vk, &VAULT_ID, p.epoch);
        let id = ManifestId {
            epoch: p.epoch,
            device_id: p.device_id,
            gen: p.gen,
        };
        assert!(open_manifest(&root, &VAULT_ID, id, data).is_err());
    }
});
