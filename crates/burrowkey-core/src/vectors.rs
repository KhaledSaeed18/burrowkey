//! The machine-readable test vectors of FORMAT §14: what an independent
//! implementation needs to check itself against.
//!
//! `tests/vectors/v1.json` is generated here from fixed inputs and
//! committed. The test recomputes it and compares, so the format cannot
//! drift without the file changing. After a deliberate format change:
//!
//!     BURROWKEY_WRITE_VECTORS=1 cargo test -p burrowkey-core --lib vectors
//!
//! Every key, password and code in the file is fake. The header, object and
//! manifest belong to one small vault: the manifest names the object and
//! the header, and all three open with the keys given.

use std::fmt::Write as _;

use crate::cbor::{self, Value};
use crate::envelope::{
    manifest_file_name, object_hash, object_path, open_manifest, open_object, seal_manifest_with,
    seal_object_with, to_hex, ManifestId, AUTH_TYPE_V1, KIND_ITEM_REVISION,
};
use crate::header::{Header, HeaderRandomness, NewHeader, FORMAT_VERSION};
use crate::keys::{
    self, argon2id, decode_kit_code, encode_kit_code, info, labels, raw, AeadKey, Field, KdfParams,
    MacKey, Password, Policy, RecoveryCode, SecretKey, VaultKey, WHITE_SPACE,
};
use crate::record::{ManifestBody, Record};

const FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/v1.json");

const VAULT_ID: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
];
const EPOCH: u32 = 1;
const VK: [u8; 32] = [0x11; 32];
const SK: [u8; 32] = [0x22; 32];
const R: [u8; 32] = [0x33; 32];
const PASSWORD: &str = "correct horse battery staple";
const DEVICE_ID: [u8; 16] = [0xD1; 16];
const GEN: u64 = 1;
const ITEM_ID: [u8; 16] = [0x1A; 16];
const REV_ID: [u8; 16] = [0x2B; 16];
const FIELD_ID: [u8; 16] = [0xF1; 16];
const WRITTEN_AT: u64 = 1_765_584_000;
const OBJECT_SALT: [u8; 32] = [0x5A; 32];
const OBJECT_NONCE: [u8; 24] = [0x4E; 24];
const MANIFEST_SALT: [u8; 32] = [0x5B; 32];
const MANIFEST_NONCE: [u8; 24] = [0x4F; 24];

/// The floor of the v1 policy (FORMAT §5.1): the cheapest parameters a real
/// header may carry.
const FLOOR: KdfParams = KdfParams {
    m_kib: 64 * 1024,
    t: 3,
    p: 1,
};

fn randomness() -> HeaderRandomness {
    HeaderRandomness {
        sk_nonce: [0xA1; 24],
        password_slot_id: [0xB1; 16],
        salt: [0xC1; 32],
        password_wrap_nonce: [0xD1; 24],
        recovery_slot_id: [0xB2; 16],
        recovery_wrap_nonce: [0xD2; 24],
    }
}

enum Json {
    Str(String),
    Num(u64),
    Arr(Vec<Json>),
    Obj(Vec<(&'static str, Json)>),
}

fn s(text: impl Into<String>) -> Json {
    Json::Str(text.into())
}

fn h(bytes: &[u8]) -> Json {
    Json::Str(to_hex(bytes))
}

fn n(value: impl Into<u64>) -> Json {
    Json::Num(value.into())
}

fn render(j: &Json, depth: usize, out: &mut String) {
    let pad = "  ".repeat(depth + 1);
    let close = "  ".repeat(depth);
    match j {
        Json::Str(text) => {
            out.push('"');
            for c in text.chars() {
                match c {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    c if c.is_ascii() && !c.is_ascii_control() => out.push(c),
                    c => panic!("the vector file is plain ASCII; got {c:?}"),
                }
            }
            out.push('"');
        }
        Json::Num(v) => write!(out, "{v}").unwrap(),
        Json::Arr(items) if items.is_empty() => out.push_str("[]"),
        Json::Arr(items) => {
            out.push_str("[\n");
            for (i, item) in items.iter().enumerate() {
                out.push_str(&pad);
                render(item, depth + 1, out);
                out.push_str(if i + 1 < items.len() { ",\n" } else { "\n" });
            }
            write!(out, "{close}]").unwrap();
        }
        Json::Obj(pairs) => {
            out.push_str("{\n");
            for (i, (key, value)) in pairs.iter().enumerate() {
                write!(out, "{pad}\"{key}\": ").unwrap();
                render(value, depth + 1, out);
                out.push_str(if i + 1 < pairs.len() { ",\n" } else { "\n" });
            }
            write!(out, "{close}}}").unwrap();
        }
    }
}

fn code_points(text: &str) -> Json {
    Json::Arr(
        text.chars()
            .map(|c| s(format!("U+{:04X}", c as u32)))
            .collect(),
    )
}

fn password_vectors() -> Json {
    let accepted = [
        PASSWORD,
        "\u{00B4}abc",
        "abc\u{00B4}",
        "\u{00A0}pass\u{00A0}word\u{00A0}",
        "\u{3000}\u{3000}\u{79D8}\u{5BC6}\u{3000}",
        "caf\u{00E9}",
        "cafe\u{0301}",
        "\u{FB01}ne",
        "\u{FF30}\u{FF41}\u{FF53}\u{FF53}",
        "x\u{00B2}",
        "\t\n\r\u{2028} a b \u{205F}\u{0085}",
        "\u{E000}",
    ];
    let rejected = [
        "",
        " ",
        " \u{00A0}\u{3000}\u{2000} ",
        "a\u{0378}",
        "\u{E0080}",
        "a\u{0558}",
        "\u{FFFF}",
        "\u{FDD0}",
    ];
    Json::Obj(vec![
        (
            "rule",
            s("NFKD under Unicode 17.0, then White_Space trimmed from both ends, then UTF-8"),
        ),
        (
            "white_space",
            Json::Arr(
                WHITE_SPACE
                    .iter()
                    .map(|c| s(format!("U+{:04X}", *c as u32)))
                    .collect(),
            ),
        ),
        (
            "accepted",
            Json::Arr(
                accepted
                    .iter()
                    .map(|input| {
                        let pw = Password::normalize(input).expect("accepted password");
                        Json::Obj(vec![
                            ("input_code_points", code_points(input)),
                            ("input_utf8", h(input.as_bytes())),
                            ("pw", h(pw.as_bytes())),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "rejected",
            Json::Arr(
                rejected
                    .iter()
                    .map(|input| {
                        let e = Password::normalize(input).expect_err("rejected password");
                        Json::Obj(vec![
                            ("input_code_points", code_points(input)),
                            ("input_utf8", h(input.as_bytes())),
                            ("error", s(format!("{e:?}"))),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

fn kdf_json(p: KdfParams) -> Vec<(&'static str, Json)> {
    vec![("m_kib", n(p.m_kib)), ("t", n(p.t)), ("p", n(p.p))]
}

/// The vectors, and `a` of the first one (the header's).
fn argon2_vectors(pw: &Password, salt: &[u8; 32]) -> (Json, keys::Argon2Output) {
    let lanes = KdfParams { p: 4, ..FLOOR };
    let small = KdfParams::INSECURE_TEST_ONLY;
    let cases = [
        ("the v1 floor; used by the header below", FLOOR, Policy::V1),
        ("the v1 floor with four lanes", lanes, Policy::V1),
        (
            "below the v1 floor: for quick checks only, no v1 header may carry it",
            small,
            Policy::INSECURE_TEST_ONLY,
        ),
    ];
    let mut outputs = Vec::new();
    let mut rows = Vec::new();
    for (note, params, policy) in &cases {
        let a = argon2id(pw, salt, *params, policy).expect("argon2id");
        let mut pairs = vec![
            ("note", s(*note)),
            ("pw", h(pw.as_bytes())),
            ("salt", h(salt)),
        ];
        pairs.extend(kdf_json(*params));
        pairs.push(("a", h(raw::argon2_output(&a))));
        rows.push(Json::Obj(pairs));
        outputs.push(a);
    }
    (Json::Arr(rows), outputs.swap_remove(0))
}

fn info_vectors(r: &HeaderRandomness) -> Json {
    let prefix = [VAULT_ID[0], VAULT_ID[1]];
    let v = Field::Id(&VAULT_ID);
    let ver = Field::U16(FORMAT_VERSION);
    let rows: Vec<(&str, &str, Vec<Field<'_>>)> = vec![
        (
            labels::KEK,
            "vault_id(16) slot_id(16)",
            vec![Field::Id(&VAULT_ID), Field::Id(&r.password_slot_id)],
        ),
        (
            labels::SLOT_MAC_KEY,
            "vault_id(16) slot_id(16)",
            vec![Field::Id(&VAULT_ID), Field::Id(&r.password_slot_id)],
        ),
        (
            labels::HEADER_MAC,
            "vault_id(16) epoch(4)",
            vec![Field::Id(&VAULT_ID), Field::U32(EPOCH)],
        ),
        (
            labels::SK_WRAP,
            "vault_id(16) epoch(4)",
            vec![Field::Id(&VAULT_ID), Field::U32(EPOCH)],
        ),
        (
            labels::MANIFEST_ROOT,
            "vault_id(16) epoch(4)",
            vec![Field::Id(&VAULT_ID), Field::U32(EPOCH)],
        ),
        (
            labels::OBJECT_ROOT,
            "vault_id(16) epoch(4)",
            vec![Field::Id(&VAULT_ID), Field::U32(EPOCH)],
        ),
        (
            labels::KCV,
            "vault_id(16) epoch(4)",
            vec![Field::Id(&VAULT_ID), Field::U32(EPOCH)],
        ),
        (
            labels::MANIFEST_KEY,
            "device_id(16) gen(8) file_salt(32)",
            vec![
                Field::Id(&DEVICE_ID),
                Field::U64(GEN),
                Field::Bytes32(&MANIFEST_SALT),
            ],
        ),
        (
            labels::OBJECT_KEY,
            "kind(1) file_salt(32)",
            vec![Field::U8(KIND_ITEM_REVISION), Field::Bytes32(&OBJECT_SALT)],
        ),
        (
            labels::SK_AAD,
            "format_version(2) vault_id(16) epoch(4)",
            vec![Field::U16(FORMAT_VERSION), v, Field::U32(EPOCH)],
        ),
        (
            labels::WRAP_AAD,
            "format_version(2) vault_id(16) epoch(4) slot_id(16) slot_type(1)",
            vec![
                Field::U16(FORMAT_VERSION),
                Field::Id(&VAULT_ID),
                Field::U32(EPOCH),
                Field::Id(&r.password_slot_id),
                Field::U8(1),
            ],
        ),
        (
            labels::SLOT_MAC_INPUT,
            "format_version(2) vault_id(16) epoch(4)",
            vec![ver, Field::Id(&VAULT_ID), Field::U32(EPOCH)],
        ),
        (
            labels::OBJECT_AAD,
            "format_version(2) vault_id(16) kind(1) epoch(4)",
            vec![
                Field::U16(FORMAT_VERSION),
                Field::Id(&VAULT_ID),
                Field::U8(KIND_ITEM_REVISION),
                Field::U32(EPOCH),
            ],
        ),
        (
            labels::MANIFEST_AAD,
            "format_version(2) vault_id(16) auth_type(1) epoch(4) device_id(16) gen(8)",
            vec![
                Field::U16(FORMAT_VERSION),
                Field::Id(&VAULT_ID),
                Field::U8(AUTH_TYPE_V1),
                Field::U32(EPOCH),
                Field::Id(&DEVICE_ID),
                Field::U64(GEN),
            ],
        ),
        (
            labels::KIT_CHECK,
            "R(32) epoch_issued(4) vault_id[0..2](2)",
            vec![
                Field::Bytes32(&R),
                Field::U32(EPOCH),
                Field::Bytes2(&prefix),
            ],
        ),
    ];
    Json::Arr(
        rows.iter()
            .map(|(label, fields, values)| {
                Json::Obj(vec![
                    ("label", s(*label)),
                    ("fields", s(*fields)),
                    ("info", h(&info(label, values))),
                ])
            })
            .collect(),
    )
}

fn kit_vectors() -> Json {
    let r = RecoveryCode::from_bytes(&R);
    let code = encode_kit_code(&r, EPOCH, &VAULT_ID);
    let lower_aliased: String = code
        .chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'l',
            '-' => ' ',
            other => other.to_ascii_lowercase(),
        })
        .collect();
    let mut other_vault = VAULT_ID;
    other_vault[0] ^= 0xFF;
    let mut mistyped = code.to_string();
    let swap = if mistyped.starts_with('A') { "B" } else { "A" };
    mistyped.replace_range(0..1, swap);
    let short = &code[..code.len() - 1];
    let bad_char = format!("U{}", &code[1..]);

    let accepted: Vec<Json> = [code.as_str(), &lower_aliased, &code.replace('-', "")]
        .iter()
        .map(|typed| {
            let k = decode_kit_code(typed, &VAULT_ID, 0).expect("kit code");
            assert_eq!(k.recovery_code, r);
            assert_eq!(k.epoch_issued, EPOCH);
            s(*typed)
        })
        .collect();
    let rejected: Vec<Json> = [
        (mistyped.as_str(), VAULT_ID, 0),
        (short, VAULT_ID, 0),
        (bad_char.as_str(), VAULT_ID, 0),
        (code.as_str(), other_vault, 0),
        (code.as_str(), VAULT_ID, EPOCH + 1),
    ]
    .iter()
    .map(|(typed, vault_id, min_epoch)| {
        let e = decode_kit_code(typed, vault_id, *min_epoch).expect_err("rejected kit code");
        Json::Obj(vec![
            ("typed", s(*typed)),
            ("vault_id", h(vault_id)),
            ("min_epoch_issued", n(*min_epoch)),
            ("error", s(format!("{e:?}"))),
        ])
    })
    .collect();

    let prefix = [VAULT_ID[0], VAULT_ID[1]];
    let check_input = info(
        labels::KIT_CHECK,
        &[
            Field::Bytes32(&R),
            Field::U32(EPOCH),
            Field::Bytes2(&prefix),
        ],
    );
    let check = &keys::sha256(&check_input)[..3];
    let mut raw_code = R.to_vec();
    raw_code.extend_from_slice(&EPOCH.to_be_bytes());
    raw_code.extend_from_slice(&prefix);
    raw_code.extend_from_slice(check);
    Json::Obj(vec![
        (
            "layout",
            s("base32(R(32) epoch_issued(4) vault_id[0..2](2) check(3)), Crockford alphabet, most significant bit first, 11 groups of 6"),
        ),
        ("alphabet", s("0123456789ABCDEFGHJKMNPQRSTVWXYZ")),
        ("r", h(&R)),
        ("epoch_issued", n(EPOCH)),
        ("vault_id", h(&VAULT_ID)),
        ("check", h(check)),
        ("bytes", h(&raw_code)),
        ("code", s(code.as_str())),
        ("accepted_as_typed", Json::Arr(accepted)),
        ("rejected", Json::Arr(rejected)),
    ])
}

fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

fn text(t: &str) -> Value {
    Value::Text(t.to_owned())
}

fn map(pairs: Vec<(&str, Value)>) -> Value {
    Value::Map(pairs.into_iter().map(|(k, v)| (text(k), v)).collect())
}

fn vv() -> Value {
    Value::Map(vec![(bytes(&DEVICE_ID), Value::Uint(1))])
}

fn record_cbor() -> Vec<u8> {
    let field = map(vec![
        ("fid", bytes(&FIELD_ID)),
        ("name", text("value")),
        ("kind", text("secret")),
        ("value", text("fake-token-not-a-secret")),
    ]);
    let item = map(vec![
        ("type", text("token")),
        ("title", text("example")),
        ("tags", Value::Array(vec![text("demo")])),
        ("fields", Value::Array(vec![field])),
    ]);
    let record = map(vec![
        ("item_id", bytes(&ITEM_ID)),
        ("rev_id", bytes(&REV_ID)),
        ("vv", vv()),
        ("parents", Value::Array(Vec::new())),
        ("author", bytes(&DEVICE_ID)),
        ("written_at", Value::Uint(WRITTEN_AT)),
        ("tombstone", Value::Bool(false)),
        ("item", item),
    ]);
    let encoded = cbor::encode(&record).expect("record encodes");
    let parsed = Record::from_cbor_bytes(&encoded).expect("the vector record is valid");
    assert_eq!(&parsed.to_cbor_bytes().unwrap()[..], &encoded[..]);
    encoded
}

fn manifest_cbor(header_hash: &[u8; 32], object_hash: &[u8; 32]) -> Vec<u8> {
    let head = map(vec![
        ("rev_id", bytes(&REV_ID)),
        ("object_hash", bytes(object_hash)),
        ("vv", vv()),
        ("tombstone", Value::Bool(false)),
    ]);
    let overview = map(vec![
        ("type", text("token")),
        ("title", text("example")),
        ("tags", Value::Array(vec![text("demo")])),
        ("field_names", Value::Array(vec![text("value")])),
    ]);
    let entry = map(vec![
        ("item_id", bytes(&ITEM_ID)),
        ("heads", Value::Array(vec![head])),
        ("history", Value::Array(Vec::new())),
        ("overview", overview),
    ]);
    let body = map(vec![
        ("min_reader", Value::Uint(1)),
        ("header_hash", bytes(header_hash)),
        ("written_at", Value::Uint(WRITTEN_AT)),
        ("seen", Value::Map(Vec::new())),
        ("entries", Value::Array(vec![entry])),
    ]);
    let encoded = cbor::encode(&body).expect("manifest body encodes");
    let parsed = ManifestBody::from_cbor_bytes(&encoded).expect("the vector manifest is valid");
    assert_eq!(&parsed.to_cbor_bytes().unwrap()[..], &encoded[..]);
    encoded
}

fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text).expect("hex")
}

fn cbor_vectors() -> Json {
    let mut nested_ok = "80".to_owned();
    while cbor::decode(&unhex(&format!("81{nested_ok}"))).is_ok() {
        nested_ok = format!("81{nested_ok}");
    }
    let nested_bad = format!("81{nested_ok}");
    let accept = [
        ("00", "uint 0"),
        ("17", "uint 23"),
        ("1818", "uint 24"),
        ("18ff", "uint 255"),
        ("190100", "uint 256"),
        ("1a00010000", "uint 65536"),
        ("1b0000000100000000", "uint 2^32"),
        ("1bffffffffffffffff", "uint 2^64 - 1"),
        ("40", "empty byte string"),
        ("4401020304", "byte string"),
        ("60", "empty text"),
        ("6161", "text a"),
        ("63e282ac", "text U+20AC"),
        ("80", "empty array"),
        ("83010203", "array"),
        ("a0", "empty map"),
        ("a201026161f5", "map with a uint key, then a text key"),
        (
            "a2616201626161 02",
            "keys b, aa: bytewise order of the encoded keys",
        ),
        ("a14101f4", "map with a byte-string key"),
        ("f4", "false"),
        ("f5", "true"),
        (nested_ok.as_str(), "the deepest nesting accepted"),
    ];
    let reject = [
        ("", "empty input"),
        ("1800", "uint 0 in two bytes"),
        ("1817", "uint 23 in two bytes"),
        ("190001", "uint 1 in three bytes"),
        ("1a00000001", "uint 1 in five bytes"),
        ("1b0000000000000001", "uint 1 in nine bytes"),
        ("5800", "length 0 in two bytes"),
        ("1c", "reserved additional information"),
        ("20", "negative integer"),
        ("c000", "tag"),
        ("f6", "null"),
        ("f7", "undefined"),
        ("f0", "another simple value"),
        ("f820", "simple value in two bytes"),
        ("f93c00", "half float"),
        ("fa3f800000", "single float"),
        ("fb3ff0000000000000", "double float"),
        ("5f", "indefinite byte string"),
        ("7f", "indefinite text"),
        ("9f", "indefinite array"),
        ("bf", "indefinite map"),
        ("ff", "break"),
        ("61ff", "text that is not UTF-8"),
        ("6261", "text shorter than its length"),
        ("5affffffff", "length far beyond the input"),
        ("8201", "array shorter than its length"),
        ("0000", "trailing bytes"),
        ("a2626161 01 6162 02", "keys aa, b: not in bytewise order"),
        ("a2616101010 2", "text key before uint key"),
        ("a201010102", "duplicate key"),
        ("a18001", "array as a map key"),
        ("a1f401", "bool as a map key"),
        (nested_bad.as_str(), "one level deeper than accepted"),
    ];
    let clean = |t: &str| t.replace(' ', "");
    Json::Obj(vec![
        (
            "accept",
            Json::Arr(
                accept
                    .iter()
                    .map(|(hex_text, what)| {
                        let input = unhex(&clean(hex_text));
                        let value = cbor::decode(&input).expect("accepted CBOR");
                        assert_eq!(cbor::encode(&value).unwrap(), input, "{what}");
                        Json::Obj(vec![("cbor", h(&input)), ("what", s(*what))])
                    })
                    .collect(),
            ),
        ),
        (
            "reject",
            Json::Arr(
                reject
                    .iter()
                    .map(|(hex_text, what)| {
                        let input = unhex(&clean(hex_text));
                        let e = cbor::decode(&input).expect_err("rejected CBOR");
                        Json::Obj(vec![
                            ("cbor", h(&input)),
                            ("what", s(*what)),
                            ("error", s(format!("{e:?}"))),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

fn generate() -> String {
    let random = randomness();
    let pw = Password::normalize(PASSWORD).unwrap();
    let vk = VaultKey::from_bytes(&VK);
    let sk = SecretKey::from_bytes(&SK);
    let r = RecoveryCode::from_bytes(&R);

    let header = Header::build_with(
        &NewHeader {
            vault_id: VAULT_ID,
            epoch: EPOCH,
            vault_key: &vk,
            secret_key: &sk,
            password: &pw,
            recovery_code: &r,
            kdf_params: FLOOR,
        },
        &Policy::V1,
        &random,
    )
    .expect("header builds");
    let unlocked = header.unlock_with_recovery_code(&r).expect("kit unlocks");
    assert_eq!(unlocked.vault_key, vk);
    assert_eq!(unlocked.secret_key, sk);

    let (argon2_json, a) = argon2_vectors(&pw, &random.salt);
    let root1 = keys::slot_root_password(&a, &sk);
    let root2 = keys::slot_root_recovery(&r);
    let mroot = keys::manifest_root(&vk, &VAULT_ID, EPOCH);
    let oroot = keys::object_root(&vk, &VAULT_ID, EPOCH);

    let record = record_cbor();
    let object = seal_object_with(
        &oroot,
        &VAULT_ID,
        EPOCH,
        KIND_ITEM_REVISION,
        &record,
        OBJECT_SALT,
        OBJECT_NONCE,
    )
    .expect("object seals");
    assert_eq!(
        &open_object(&oroot, &VAULT_ID, EPOCH, &object).unwrap()[..],
        &record[..]
    );
    let object_hash = object_hash(&object);

    let body = manifest_cbor(&header.sha256(), &object_hash);
    let id = ManifestId {
        epoch: EPOCH,
        device_id: DEVICE_ID,
        gen: GEN,
    };
    let manifest = seal_manifest_with(
        &mroot,
        &VAULT_ID,
        id,
        AUTH_TYPE_V1,
        &body,
        MANIFEST_SALT,
        MANIFEST_NONCE,
    )
    .expect("manifest seals");
    assert_eq!(
        &open_manifest(&mroot, &VAULT_ID, id, &manifest).unwrap()[..],
        &body[..]
    );

    let derivation = Json::Obj(vec![
        ("vault_id", h(&VAULT_ID)),
        ("epoch", n(EPOCH)),
        ("a", h(raw::argon2_output(&a))),
        ("secret_key", h(&SK)),
        ("recovery_code", h(&R)),
        ("vault_key", h(&VK)),
        ("slot_root_type_1", h(raw::slot_root(&root1))),
        ("slot_root_type_2", h(raw::slot_root(&root2))),
        ("type_1_slot_id", h(&random.password_slot_id)),
        (
            "type_1_kek",
            h(keys::kek(&root1, &VAULT_ID, &random.password_slot_id).aead_key()),
        ),
        (
            "type_1_slot_mac_key",
            h(keys::slot_mac_key(&root1, &VAULT_ID, &random.password_slot_id).mac_key()),
        ),
        ("type_2_slot_id", h(&random.recovery_slot_id)),
        (
            "type_2_kek",
            h(keys::kek(&root2, &VAULT_ID, &random.recovery_slot_id).aead_key()),
        ),
        (
            "type_2_slot_mac_key",
            h(keys::slot_mac_key(&root2, &VAULT_ID, &random.recovery_slot_id).mac_key()),
        ),
        (
            "header_mac_key",
            h(keys::header_mac_key(&vk, &VAULT_ID, EPOCH).mac_key()),
        ),
        (
            "sk_wrap_key",
            h(keys::sk_wrap_key(&vk, &VAULT_ID, EPOCH).aead_key()),
        ),
        ("manifest_root", h(raw::manifest_root(&mroot))),
        ("object_root", h(raw::object_root(&oroot))),
        ("kcv", h(keys::kcv(&vk, &VAULT_ID, EPOCH).as_bytes())),
        (
            "manifest_key",
            h(keys::manifest_key(&mroot, &DEVICE_ID, GEN, &MANIFEST_SALT).aead_key()),
        ),
        (
            "object_key",
            h(keys::object_key(&oroot, KIND_ITEM_REVISION, &OBJECT_SALT).aead_key()),
        ),
    ]);

    let mut header_json = vec![
        ("vault_id", h(&VAULT_ID)),
        ("epoch", n(EPOCH)),
        ("password_utf8", h(PASSWORD.as_bytes())),
        ("secret_key", h(&SK)),
        ("recovery_code", h(&R)),
        ("vault_key", h(&VK)),
    ];
    header_json.extend(kdf_json(FLOOR));
    header_json.extend([
        ("sk_nonce", h(&random.sk_nonce)),
        ("type_1_slot_id", h(&random.password_slot_id)),
        ("type_1_salt", h(&random.salt)),
        ("type_1_wrap_nonce", h(&random.password_wrap_nonce)),
        ("type_2_slot_id", h(&random.recovery_slot_id)),
        ("type_2_wrap_nonce", h(&random.recovery_wrap_nonce)),
        ("file", h(header.as_bytes())),
        ("sha256", h(&header.sha256())),
        ("name", s(format!("headers/{}", header.file_name()))),
        (
            "second_copy",
            s(format!("headers/{}", header.second_file_name())),
        ),
    ]);

    let root = Json::Obj(vec![
        ("format", s("burrowkey vault format v1, test vectors")),
        (
            "note",
            s("Generated by crates/burrowkey-core/src/vectors.rs. Byte strings are lowercase hex. Every key, password and code here is fake."),
        ),
        ("format_version", n(FORMAT_VERSION)),
        (
            "labels",
            Json::Arr(labels::ALL.iter().map(|l| s(*l)).collect()),
        ),
        ("password", password_vectors()),
        ("argon2id", argon2_json),
        ("info", info_vectors(&random)),
        ("derivation", derivation),
        ("kit_code", kit_vectors()),
        ("header", Json::Obj(header_json)),
        (
            "object",
            Json::Obj(vec![
                ("kind", n(KIND_ITEM_REVISION)),
                ("epoch", n(EPOCH)),
                ("file_salt", h(&OBJECT_SALT)),
                ("nonce", h(&OBJECT_NONCE)),
                ("record_cbor", h(&record)),
                ("file", h(&object)),
                ("sha256", h(&object_hash)),
                ("name", s(object_path(&object_hash))),
            ]),
        ),
        (
            "manifest",
            Json::Obj(vec![
                ("auth_type", n(AUTH_TYPE_V1)),
                ("epoch", n(EPOCH)),
                ("device_id", h(&DEVICE_ID)),
                ("gen", n(GEN)),
                ("file_salt", h(&MANIFEST_SALT)),
                ("nonce", h(&MANIFEST_NONCE)),
                ("body_cbor", h(&body)),
                ("file", h(&manifest)),
                ("sha256", h(&keys::sha256(&manifest))),
                (
                    "name",
                    s(format!(
                        "manifests/{}/{}",
                        to_hex(&DEVICE_ID),
                        manifest_file_name(EPOCH, GEN)
                    )),
                ),
            ]),
        ),
        ("cbor", cbor_vectors()),
    ]);
    let mut out = String::new();
    render(&root, 0, &mut out);
    out.push('\n');
    out
}

#[test]
fn committed_vectors_match_the_code() {
    let generated = generate();
    if std::env::var_os("BURROWKEY_WRITE_VECTORS").is_some() {
        std::fs::write(FILE, &generated).expect("write the vector file");
    }
    let committed = std::fs::read_to_string(FILE).expect("tests/vectors/v1.json is committed");
    assert!(
        committed == generated,
        "the format's test vectors changed; if that is intended, regenerate {FILE} (see src/vectors.rs)"
    );
}
