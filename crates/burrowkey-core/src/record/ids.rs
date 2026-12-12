//! Fixed-size identifiers and hashes (FORMAT §2: "All IDs are 16 random
//! bytes"; hashes are SHA-256).
//!
//! These are not secret: device IDs appear in file names, and item and
//! revision IDs are stored next to the ciphertext they describe. `Debug`
//! therefore prints them in hex.

use std::fmt;

macro_rules! byte_id {
    ($(#[$doc:meta])* $name:ident, $len:expr) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; $len]);

        impl $name {
            /// Length in bytes.
            pub const LEN: usize = $len;

            /// The raw bytes.
            pub fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            /// Lowercase hex, as used in file names.
            pub fn to_hex(&self) -> String {
                let mut s = String::with_capacity(2 * $len);
                for b in self.0 {
                    s.push(char::from(HEX[usize::from(b >> 4)]));
                    s.push(char::from(HEX[usize::from(b & 0x0f)]));
                }
                s
            }
        }

        impl From<[u8; $len]> for $name {
            fn from(b: [u8; $len]) -> Self {
                $name(b)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.to_hex())
            }
        }
    };
}

const HEX: &[u8; 16] = b"0123456789abcdef";

byte_id!(
    /// `item_id`: identifies an item across all its revisions; never reused (§6).
    ItemId,
    16
);
byte_id!(
    /// `rev_id`: identifies one revision, across re-encryption (§6).
    RevId,
    16
);
byte_id!(
    /// `device_id`: one per device and local tree (§3.1).
    DeviceId,
    16
);
byte_id!(
    /// `fid`: a field's ID, stable across revisions (§6).
    FieldId,
    16
);
byte_id!(
    /// A SHA-256 output: object names, `object_hash`, `header_hash`,
    /// `prev_manifest` (§6, §7).
    Hash32,
    32
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_and_debug() {
        let mut b = [0u8; 16];
        b[0] = 0xab;
        b[15] = 0x01;
        let id = ItemId(b);
        assert_eq!(id.to_hex(), "ab000000000000000000000000000001");
        assert_eq!(
            format!("{id:?}"),
            "ItemId(ab000000000000000000000000000001)"
        );
        assert_eq!(Hash32([0xff; 32]).to_hex(), "ff".repeat(32));
        assert!(RevId([0; 16]) < RevId([1; 16]));
    }
}
