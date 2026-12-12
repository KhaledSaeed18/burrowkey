//! Strict CBOR subset (FORMAT §12), hand-written, no CBOR dependency.
//!
//! Accepted: unsigned integers (major 0), byte strings (2), text strings (3),
//! arrays (4), maps (5), `false` and `true`. Everything else is rejected.
//!
//! * Definite lengths only; every integer and length argument is in its
//!   shortest form.
//! * Map keys are `Uint`, `Bytes` or `Text`, sorted bytewise by their encoded
//!   form (RFC 8949 §4.2.1), with no duplicates.
//! * Depth: the top-level item is at level 0; the items directly inside a
//!   container at level `n` are at level `n + 1`. No item may be at a level
//!   greater than [`MAX_DEPTH`] (8). So a scalar inside eight nested arrays
//!   is accepted and one inside nine is rejected; an empty array at level 8
//!   is accepted and at level 9 is rejected.
//! * Text is valid UTF-8; no trailing bytes.
//! * Before allocating for `n` array items or map pairs, `n` must not exceed
//!   the remaining input length; string lengths likewise.
//!
//! `encode(decode(b)) == b` for every accepted `b`, and
//! `decode(encode(v)) == v` for every valid `v` with canonical maps.
//!
//! Decoded `Bytes` and `Text` contents are wiped on drop, and `Debug` never
//! prints them. Error values carry no input bytes.

use std::cmp::Ordering;
use std::fmt;
use zeroize::Zeroize;

/// Maximum nesting level of any item (top level is 0).
pub const MAX_DEPTH: usize = 8;

/// Upper bound on items preallocated for one array or map. Larger
/// containers still decode; their vectors grow as items actually arrive.
const PREALLOC_CAP: usize = 1024;

/// A decoded value in the supported subset.
#[derive(Clone, PartialEq, Eq)]
pub enum Value {
    Uint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    /// Kept in canonical order after decode; `encode` sorts.
    Map(Vec<(Value, Value)>),
    Bool(bool),
}

/// One variant per violated rule. Never carries input bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Input ended inside an item header or payload.
    Truncated,
    /// Bytes remain after the single top-level item.
    TrailingBytes,
    /// Integer or length not in shortest form.
    NonShortestForm,
    /// Indefinite-length item (or break byte).
    IndefiniteLength,
    /// Additional-info values 28..=30.
    ReservedAdditionalInfo,
    /// Major type 1.
    NegativeInteger,
    /// Major type 6.
    Tag,
    /// Half, single or double float.
    Float,
    /// Simple value `null`.
    Null,
    /// Simple value `undefined`.
    Undefined,
    /// Any other simple value.
    UnsupportedSimple,
    /// Declared length exceeds the remaining input.
    LengthExceedsInput,
    /// Text string is not valid UTF-8.
    InvalidUtf8,
    /// Nesting deeper than [`MAX_DEPTH`].
    TooDeep,
    /// Map key is not Uint, Bytes or Text.
    BadKeyType,
    /// Map keys not in bytewise order of their encoding.
    UnsortedKeys,
    /// Two map keys are equal.
    DuplicateKey,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Error::Truncated => "cbor: input truncated",
            Error::TrailingBytes => "cbor: trailing bytes after item",
            Error::NonShortestForm => "cbor: integer or length not in shortest form",
            Error::IndefiniteLength => "cbor: indefinite length not allowed",
            Error::ReservedAdditionalInfo => "cbor: reserved additional information value",
            Error::NegativeInteger => "cbor: negative integers not allowed",
            Error::Tag => "cbor: tags not allowed",
            Error::Float => "cbor: floats not allowed",
            Error::Null => "cbor: null not allowed",
            Error::Undefined => "cbor: undefined not allowed",
            Error::UnsupportedSimple => "cbor: simple value not allowed",
            Error::LengthExceedsInput => "cbor: declared length exceeds remaining input",
            Error::InvalidUtf8 => "cbor: text string is not valid UTF-8",
            Error::TooDeep => "cbor: nesting too deep",
            Error::BadKeyType => "cbor: map key must be uint, bytes or text",
            Error::UnsortedKeys => "cbor: map keys not in canonical order",
            Error::DuplicateKey => "cbor: duplicate map key",
        };
        f.write_str(s)
    }
}

impl std::error::Error for Error {}

impl Drop for Value {
    fn drop(&mut self) {
        // Nested values wipe themselves through their own Drop.
        match self {
            Value::Bytes(b) => b.zeroize(),
            Value::Text(t) => t.zeroize(),
            _ => {}
        }
    }
}

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Uint(n) => write!(f, "Uint({n})"),
            Value::Bytes(b) => write!(f, "Bytes(len={})", b.len()),
            Value::Text(t) => write!(f, "Text(len={})", t.len()),
            Value::Bool(b) => write!(f, "Bool({b})"),
            Value::Array(a) => {
                write!(f, "Array(len={}) ", a.len())?;
                f.debug_list().entries(a.iter()).finish()
            }
            Value::Map(m) => {
                write!(f, "Map(len={}) ", m.len())?;
                f.debug_map()
                    .entries(m.iter().map(|(k, v)| (k, v)))
                    .finish()
            }
        }
    }
}

impl Value {
    /// Text-key lookup in a map; `None` if not a map or key absent.
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Map(m) => m.iter().find_map(|(k, v)| match k {
                Value::Text(t) if t == key => Some(v),
                _ => None,
            }),
            _ => None,
        }
    }
    pub fn as_uint(&self) -> Option<u64> {
        match self {
            Value::Uint(n) => Some(*n),
            _ => None,
        }
    }
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(t) => Some(t),
            _ => None,
        }
    }
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_map(&self) -> Option<&[(Value, Value)]> {
        match self {
            Value::Map(m) => Some(m),
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

/// Decode exactly one item; trailing bytes are an error.
pub fn decode(input: &[u8]) -> Result<Value, Error> {
    let mut d = Decoder { input, pos: 0 };
    let v = d.item(0)?;
    if d.pos != input.len() {
        return Err(Error::TrailingBytes);
    }
    Ok(v)
}

struct Decoder<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    fn remaining(&self) -> usize {
        self.input.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if n > self.remaining() {
            return Err(Error::Truncated);
        }
        let s = &self.input[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    /// Reads the argument for additional info `ai` (0..=27), shortest form
    /// enforced. Caller has already excluded 28..=31.
    fn argument(&mut self, ai: u8) -> Result<u64, Error> {
        let (n, min) = match ai {
            0..=23 => return Ok(u64::from(ai)),
            24 => (1, 24),
            25 => (2, 0x100),
            26 => (4, 0x1_0000),
            _ => (8, 0x1_0000_0000),
        };
        let mut v: u64 = 0;
        for &b in self.take(n)? {
            v = (v << 8) | u64::from(b);
        }
        if v < min {
            return Err(Error::NonShortestForm);
        }
        Ok(v)
    }

    /// A length argument that must not exceed the remaining input.
    fn length(&mut self, ai: u8) -> Result<usize, Error> {
        let n = self.argument(ai)?;
        if n > self.remaining() as u64 {
            return Err(Error::LengthExceedsInput);
        }
        Ok(n as usize)
    }

    fn item(&mut self, level: usize) -> Result<Value, Error> {
        if level > MAX_DEPTH {
            return Err(Error::TooDeep);
        }
        let initial = *self.take(1)?.first().ok_or(Error::Truncated)?;
        let major = initial >> 5;
        let ai = initial & 0x1f;
        if major != 7 {
            match ai {
                28..=30 => return Err(Error::ReservedAdditionalInfo),
                31 => return Err(Error::IndefiniteLength),
                _ => {}
            }
        }
        match major {
            0 => Ok(Value::Uint(self.argument(ai)?)),
            1 => Err(Error::NegativeInteger),
            2 => {
                let n = self.length(ai)?;
                Ok(Value::Bytes(self.take(n)?.to_vec()))
            }
            3 => {
                let n = self.length(ai)?;
                let s = std::str::from_utf8(self.take(n)?).map_err(|_| Error::InvalidUtf8)?;
                Ok(Value::Text(s.to_owned()))
            }
            4 => {
                let n = self.length(ai)?;
                // `n` is bounded by the remaining input, but a `Value` is far
                // larger than one input byte, so the preallocation is capped.
                let mut items = Vec::with_capacity(n.min(PREALLOC_CAP));
                for _ in 0..n {
                    items.push(self.item(level + 1)?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                let n = self.length(ai)?;
                // Each pair needs at least two bytes; cap the preallocation.
                let mut pairs: Vec<(Value, Value)> =
                    Vec::with_capacity(n.min(self.remaining() / 2).min(PREALLOC_CAP));
                let mut prev: Option<&'a [u8]> = None;
                for _ in 0..n {
                    if level + 1 > MAX_DEPTH {
                        return Err(Error::TooDeep);
                    }
                    let start = self.pos;
                    match self.input.get(start).map(|b| b >> 5) {
                        Some(0 | 2 | 3) => {}
                        Some(_) => return Err(Error::BadKeyType),
                        None => return Err(Error::Truncated),
                    }
                    let k = self.item(level + 1)?;
                    let enc = &self.input[start..self.pos];
                    if let Some(p) = prev {
                        match p.cmp(enc) {
                            Ordering::Less => {}
                            Ordering::Equal => return Err(Error::DuplicateKey),
                            Ordering::Greater => return Err(Error::UnsortedKeys),
                        }
                    }
                    prev = Some(enc);
                    let v = self.item(level + 1)?;
                    pairs.push((k, v));
                }
                Ok(Value::Map(pairs))
            }
            6 => Err(Error::Tag),
            _ => match ai {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                22 => Err(Error::Null),
                23 => Err(Error::Undefined),
                25..=27 => Err(Error::Float),
                31 => Err(Error::IndefiniteLength),
                28..=30 => Err(Error::ReservedAdditionalInfo),
                _ => Err(Error::UnsupportedSimple),
            },
        }
    }
}

/// Canonical encoding. Errors: duplicate map keys, non-scalar map keys,
/// nesting deeper than [`MAX_DEPTH`].
pub fn encode(value: &Value) -> Result<Vec<u8>, Error> {
    // Sized exactly first, so that the buffer never reallocates and leaves
    // an unwiped copy of a secret value behind.
    let mut out = Vec::with_capacity(encoded_len(value, 0));
    if let Err(e) = encode_into(value, 0, &mut out) {
        out.zeroize();
        return Err(e);
    }
    Ok(out)
}

fn head_len(n: u64) -> usize {
    match n {
        0..24 => 1,
        24..0x100 => 2,
        0x100..0x1_0000 => 3,
        0x1_0000..0x1_0000_0000 => 5,
        _ => 9,
    }
}

/// The length [`encode_into`] writes for `v`. Past [`MAX_DEPTH`], where the
/// encoder stops with an error, nothing is counted.
fn encoded_len(v: &Value, level: usize) -> usize {
    if level > MAX_DEPTH {
        return 0;
    }
    match v {
        Value::Uint(n) => head_len(*n),
        Value::Bytes(b) => head_len(b.len() as u64) + b.len(),
        Value::Text(t) => head_len(t.len() as u64) + t.len(),
        Value::Bool(_) => 1,
        Value::Array(a) => {
            head_len(a.len() as u64) + a.iter().map(|x| encoded_len(x, level + 1)).sum::<usize>()
        }
        Value::Map(m) => {
            head_len(m.len() as u64)
                + m.iter()
                    .map(|(k, val)| encoded_len(k, level + 1) + encoded_len(val, level + 1))
                    .sum::<usize>()
        }
    }
}

fn put_head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n < 0x100 {
        out.extend_from_slice(&[m | 24, n as u8]);
    } else if n < 0x1_0000 {
        out.push(m | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n < 0x1_0000_0000 {
        out.push(m | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

fn encode_into(v: &Value, level: usize, out: &mut Vec<u8>) -> Result<(), Error> {
    if level > MAX_DEPTH {
        return Err(Error::TooDeep);
    }
    match v {
        Value::Uint(n) => put_head(out, 0, *n),
        Value::Bytes(b) => {
            put_head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        Value::Text(t) => {
            put_head(out, 3, t.len() as u64);
            out.extend_from_slice(t.as_bytes());
        }
        Value::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
        Value::Array(a) => {
            put_head(out, 4, a.len() as u64);
            for x in a {
                encode_into(x, level + 1, out)?;
            }
        }
        Value::Map(m) => {
            if !m.is_empty() && level + 1 > MAX_DEPTH {
                return Err(Error::TooDeep);
            }
            let mut entries: Vec<(Vec<u8>, &Value)> = Vec::with_capacity(m.len());
            let mut result = Ok(());
            for (k, val) in m {
                if !matches!(k, Value::Uint(_) | Value::Bytes(_) | Value::Text(_)) {
                    result = Err(Error::BadKeyType);
                    break;
                }
                let mut kb = Vec::with_capacity(encoded_len(k, level + 1));
                if let Err(e) = encode_into(k, level + 1, &mut kb) {
                    result = Err(e);
                    break;
                }
                entries.push((kb, val));
            }
            if result.is_ok() {
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                if entries.windows(2).any(|w| w[0].0 == w[1].0) {
                    result = Err(Error::DuplicateKey);
                }
            }
            if result.is_ok() {
                put_head(out, 5, m.len() as u64);
                for (kb, val) in &entries {
                    out.extend_from_slice(kb);
                    if let Err(e) = encode_into(val, level + 1, out) {
                        result = Err(e);
                        break;
                    }
                }
            }
            // Key copies may hold secrets (byte or text keys).
            for (kb, _) in entries.iter_mut() {
                kb.zeroize();
            }
            return result;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn dec(h: &str) -> Result<Value, Error> {
        decode(&hex::decode(h).unwrap())
    }
    fn ok(h: &str) -> Value {
        dec(h).unwrap_or_else(|e| panic!("{h}: {e}"))
    }
    fn rt(h: &str) {
        assert_eq!(hex::encode(encode(&ok(h)).unwrap()), h);
    }
    fn t(s: &str) -> Value {
        Value::Text(s.into())
    }
    fn u(n: u64) -> Value {
        Value::Uint(n)
    }

    #[test]
    fn rfc_integers() {
        for (h, n) in [
            ("00", 0u64),
            ("01", 1),
            ("0a", 10),
            ("17", 23),
            ("1818", 24),
            ("1819", 25),
            ("1864", 100),
            ("1903e8", 1000),
            ("1a000f4240", 1_000_000),
            ("1b000000e8d4a51000", 1_000_000_000_000),
            ("1bffffffffffffffff", u64::MAX),
        ] {
            assert_eq!(ok(h), u(n));
            assert_eq!(hex::encode(encode(&u(n)).unwrap()), h);
        }
    }

    #[test]
    fn rfc_simple_and_strings() {
        assert_eq!(ok("f4"), Value::Bool(false));
        assert_eq!(ok("f5"), Value::Bool(true));
        assert_eq!(ok("40"), Value::Bytes(vec![]));
        assert_eq!(ok("4401020304"), Value::Bytes(vec![1, 2, 3, 4]));
        assert_eq!(ok("60"), t(""));
        assert_eq!(ok("6161"), t("a"));
        assert_eq!(ok("6449455446"), t("IETF"));
        assert_eq!(ok("62225c"), t("\"\\"));
        assert_eq!(ok("62c3bc"), t("\u{fc}"));
        assert_eq!(ok("63e6b0b4"), t("\u{6c34}"));
        for h in [
            "f4",
            "f5",
            "40",
            "4401020304",
            "60",
            "6161",
            "6449455446",
            "62225c",
            "62c3bc",
            "63e6b0b4",
        ] {
            rt(h);
        }
    }

    #[test]
    fn rfc_containers() {
        assert_eq!(ok("80"), Value::Array(vec![]));
        assert_eq!(ok("83010203"), Value::Array(vec![u(1), u(2), u(3)]));
        assert_eq!(
            ok("8301820203820405"),
            Value::Array(vec![
                u(1),
                Value::Array(vec![u(2), u(3)]),
                Value::Array(vec![u(4), u(5)])
            ])
        );
        let a25 = format!(
            "9819{}",
            (1..=25u64)
                .map(|i| hex::encode(encode(&u(i)).unwrap()))
                .collect::<String>()
        );
        let v = ok(&a25);
        assert_eq!(v.as_array().unwrap().len(), 25);
        rt(&a25);
        assert_eq!(ok("a0"), Value::Map(vec![]));
        assert_eq!(
            ok("a201020304"),
            Value::Map(vec![(u(1), u(2)), (u(3), u(4))])
        );
        let m = ok("a26161016162820203");
        assert_eq!(m.get("a"), Some(&u(1)));
        assert_eq!(m.get("b"), Some(&Value::Array(vec![u(2), u(3)])));
        assert_eq!(m.get("c"), None);
        let v = ok("826161a161626163");
        assert_eq!(
            v.as_array().unwrap()[1].get("b").unwrap().as_text(),
            Some("c")
        );
        let m5 = ok("a56161614161626142616361436164614461656145");
        assert_eq!(m5.as_map().unwrap().len(), 5);
        for h in [
            "80",
            "83010203",
            "8301820203820405",
            "a0",
            "a201020304",
            "a26161016162820203",
            "826161a161626163",
            "a56161614161626142616361436164614461656145",
        ] {
            rt(h);
        }
    }

    #[test]
    fn accessors() {
        assert_eq!(u(3).as_uint(), Some(3));
        assert_eq!(u(3).as_bool(), None);
        assert_eq!(Value::Bool(true).as_bool(), Some(true));
        assert_eq!(Value::Bytes(vec![1]).as_bytes(), Some(&[1u8][..]));
        assert_eq!(t("x").as_text(), Some("x"));
        assert_eq!(t("x").as_array(), None);
        assert_eq!(t("x").as_map(), None);
        assert_eq!(t("x").get("x"), None);
    }

    #[test]
    fn rejects_banned_types() {
        for (h, e) in [
            ("20", Error::NegativeInteger),
            ("3863", Error::NegativeInteger),
            ("c074323031332d30332d32315432303a30343a30305a", Error::Tag),
            ("c11a514b67b0", Error::Tag),
            ("d818456449455446", Error::Tag),
            ("f90000", Error::Float),
            ("f93c00", Error::Float),
            ("fa47c35000", Error::Float),
            ("fb3ff199999999999a", Error::Float),
            ("f6", Error::Null),
            ("f7", Error::Undefined),
            ("f0", Error::UnsupportedSimple),
            ("f3", Error::UnsupportedSimple),
            ("f8ff", Error::UnsupportedSimple),
            ("f820", Error::UnsupportedSimple),
            ("ff", Error::IndefiniteLength),
            ("fc", Error::ReservedAdditionalInfo),
            ("1c", Error::ReservedAdditionalInfo),
            ("5d", Error::ReservedAdditionalInfo),
            ("9e", Error::ReservedAdditionalInfo),
        ] {
            assert_eq!(dec(h), Err(e), "{h}");
        }
        // Banned inside containers too.
        assert_eq!(dec("8120"), Err(Error::NegativeInteger));
        assert_eq!(dec("a16161f6"), Err(Error::Null));
    }

    #[test]
    fn rejects_indefinite_lengths() {
        for h in [
            "1f",
            "5fff",
            "5f4101ff",
            "7fff",
            "7f6161ff",
            "9fff",
            "9f01ff",
            "bfff",
            "bf6161 01ff",
        ] {
            let h = h.replace(' ', "");
            assert_eq!(dec(&h), Err(Error::IndefiniteLength), "{h}");
        }
    }

    #[test]
    fn rejects_non_shortest_integers() {
        for h in [
            "1800",
            "1817",
            "190000",
            "1900ff",
            "1900 17",
            "1a00000000",
            "1a0000ffff",
            "1a00000100",
            "1b0000000000000000",
            "1b00000000ffffffff",
            "1b0000000000000100",
        ] {
            let h = h.replace(' ', "");
            assert_eq!(dec(&h), Err(Error::NonShortestForm), "{h}");
        }
        // Boundaries that ARE shortest.
        for h in [
            "1818",
            "18ff",
            "190100",
            "19ffff",
            "1a00010000",
            "1affffffff",
            "1b0000000100000000",
        ] {
            assert!(dec(h).is_ok(), "{h}");
        }
    }

    #[test]
    fn rejects_non_shortest_lengths() {
        for major in [2u8, 3, 4, 5] {
            let m = major << 5;
            let cases: [Vec<u8>; 8] = [
                vec![m | 24, 0],
                vec![m | 24, 23],
                vec![m | 25, 0, 0],
                vec![m | 25, 0, 255],
                vec![m | 26, 0, 0, 0, 0],
                vec![m | 26, 0, 0, 255, 255],
                vec![m | 27, 0, 0, 0, 0, 0, 0, 0, 0],
                vec![m | 27, 0, 0, 0, 0, 255, 255, 255, 255],
            ];
            for c in cases {
                assert_eq!(
                    decode(&c),
                    Err(Error::NonShortestForm),
                    "major {major} {c:?}"
                );
            }
        }
    }

    #[test]
    fn rejects_map_problems() {
        // unsorted: "b" before "a"
        assert_eq!(dec("a2616201616101"), Err(Error::UnsortedKeys));
        // unsorted ints
        assert_eq!(dec("a203040102"), Err(Error::UnsortedKeys));
        // longer encoded key before shorter ("aa" 62.. vs "b" 61..)
        assert_eq!(
            dec("a2626161016162 02".replace(' ', "").as_str()),
            Err(Error::UnsortedKeys)
        );
        // duplicates
        assert_eq!(dec("a2616101616102"), Err(Error::DuplicateKey));
        assert_eq!(dec("a201020103"), Err(Error::DuplicateKey));
        // bad key types
        for h in [
            "a1f401",
            "a1800 1".replace(' ', "").as_str(),
            "a1a00001",
            "a1f50 1".replace(' ', "").as_str(),
            "a12001",
            "a1c00001",
        ] {
            assert_eq!(dec(h), Err(Error::BadKeyType), "{h}");
        }
        // mixed key types sort by encoding: uint(0x00) < bytes(0x41) < text(0x61)
        assert!(dec("a3 00 00 4100 00 6161 00".replace(' ', "").as_str()).is_ok());
        assert_eq!(
            dec("a2 6161 00 00 00".replace(' ', "").as_str()),
            Err(Error::UnsortedKeys)
        );
        // missing value
        assert_eq!(dec("a16161"), Err(Error::Truncated));
    }

    fn nest_arrays(n: usize, leaf: &[u8]) -> Vec<u8> {
        let mut v = vec![0x81; n];
        v.extend_from_slice(leaf);
        v
    }

    #[test]
    fn depth_boundary() {
        // scalar at level 8 inside 8 arrays: ok
        assert!(decode(&nest_arrays(8, &[0x00])).is_ok());
        // scalar at level 9: rejected
        assert_eq!(decode(&nest_arrays(9, &[0x00])), Err(Error::TooDeep));
        // empty array at level 8 ok, at level 9 rejected
        assert!(decode(&nest_arrays(7, &[0x80])).is_ok());
        assert!(decode(&nest_arrays(8, &[0x80])).is_ok());
        assert_eq!(decode(&nest_arrays(9, &[0x80])), Err(Error::TooDeep));
        // top-level scalar is depth 0
        assert!(decode(&[0x00]).is_ok());
        // maps count too: value nesting
        let mut m = Vec::new();
        for _ in 0..8 {
            m.extend_from_slice(&[0xa1, 0x61, 0x61]);
        }
        let mut ok_m = m.clone();
        ok_m.push(0x00);
        assert!(decode(&ok_m).is_ok());
        let mut bad_m = m;
        bad_m.extend_from_slice(&[0xa1, 0x61, 0x61, 0x00]);
        assert_eq!(decode(&bad_m), Err(Error::TooDeep));
        // very deep input does not overflow the stack
        assert_eq!(decode(&vec![0x81; 100_000]), Err(Error::TooDeep));
        // encode boundary
        let mut v = Value::Uint(0);
        for _ in 0..8 {
            v = Value::Array(vec![v]);
        }
        assert!(encode(&v).is_ok());
        assert_eq!(encode(&Value::Array(vec![v])), Err(Error::TooDeep));
        let mut v = Value::Array(vec![]);
        for _ in 0..8 {
            v = Value::Array(vec![v]);
        }
        assert!(encode(&v).is_ok());
        assert_eq!(encode(&Value::Array(vec![v])), Err(Error::TooDeep));
    }

    #[test]
    fn rejects_invalid_utf8() {
        for h in [
            "61ff",
            "62c328",
            "63e0 80 80",
            "62c080",
            "63eda080",
            "64f4908080",
        ] {
            let h = h.replace(' ', "");
            assert_eq!(dec(&h), Err(Error::InvalidUtf8), "{h}");
        }
        // invalid UTF-8 in a byte string is fine
        assert!(dec("41ff").is_ok());
    }

    #[test]
    fn rejects_trailing_and_empty() {
        assert_eq!(dec("0000"), Err(Error::TrailingBytes));
        assert_eq!(dec("80ff"), Err(Error::TrailingBytes));
        assert_eq!(dec("f400"), Err(Error::TrailingBytes));
        assert_eq!(decode(&[]), Err(Error::Truncated));
    }

    #[test]
    fn rejects_every_truncation() {
        let v = Value::Map(vec![
            (t("a"), u(70000)),
            (
                t("bb"),
                Value::Array(vec![
                    Value::Bytes(vec![9; 30]),
                    t("hello"),
                    Value::Bool(true),
                    u(1 << 40),
                ]),
            ),
        ]);
        let enc = encode(&v).unwrap();
        assert_eq!(decode(&enc).unwrap(), v);
        for i in 0..enc.len() {
            assert!(decode(&enc[..i]).is_err(), "prefix {i}");
        }
    }

    #[test]
    fn rejects_huge_lengths() {
        for major in [2u8, 3, 4, 5] {
            let m = major << 5;
            let mut cases: Vec<Vec<u8>> = vec![
                vec![m | 24, 200],
                vec![m | 25, 0xff, 0xff],
                vec![m | 26, 0xff, 0xff, 0xff, 0xff],
                vec![m | 27, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                vec![m | 27, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                vec![m | 27, 0, 0, 0, 1, 0, 0, 0, 0],
                vec![m | 26, 0, 1, 0, 0, 1, 2, 3],
            ];
            // length equal to remaining + 1
            cases.push(vec![m | 3, 1, 2]);
            for c in cases {
                assert_eq!(
                    decode(&c),
                    Err(Error::LengthExceedsInput),
                    "major {major} {c:?}"
                );
            }
        }
        // array of n needs n bytes: 3 items declared, 2 bytes present
        assert_eq!(dec("830102"), Err(Error::LengthExceedsInput));
        // n == remaining but items run out
        assert!(decode(&[0x82, 0x82, 0x00]).is_err());
    }

    #[test]
    fn encode_rejects_bad_input() {
        let dup = Value::Map(vec![(u(1), u(1)), (u(1), u(2))]);
        assert_eq!(encode(&dup), Err(Error::DuplicateKey));
        let bad = Value::Map(vec![(Value::Bool(true), u(1))]);
        assert_eq!(encode(&bad), Err(Error::BadKeyType));
        let bad = Value::Map(vec![(Value::Array(vec![]), u(1))]);
        assert_eq!(encode(&bad), Err(Error::BadKeyType));
        // sorts
        let m = Value::Map(vec![
            (t("b"), u(1)),
            (t("a"), u(2)),
            (u(5), u(3)),
            (Value::Bytes(vec![]), u(4)),
        ]);
        let enc = encode(&m).unwrap();
        let back = decode(&enc).unwrap();
        assert_eq!(
            back,
            Value::Map(vec![
                (u(5), u(3)),
                (Value::Bytes(vec![]), u(4)),
                (t("a"), u(2)),
                (t("b"), u(1))
            ])
        );
        assert_eq!(encode(&back).unwrap(), enc);
    }

    #[test]
    fn debug_hides_contents() {
        let marker = [0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe];
        let v = Value::Map(vec![
            (t("pw"), t("hunter2")),
            (t("key"), Value::Bytes(marker.to_vec())),
            (
                t("nested"),
                Value::Array(vec![t("hunter2"), Value::Bytes(marker.to_vec())]),
            ),
        ]);
        for s in [format!("{v:?}"), format!("{v:#?}")] {
            assert!(!s.contains("hunter2"));
            assert!(!s.contains("pw"));
            assert!(!s.contains("nested"));
            for pat in [
                "deadbeef",
                "DEADBEEF",
                "222, 173",
                "0xde",
                "[222",
                "3735928559",
            ] {
                assert!(!s.contains(pat), "{pat}");
            }
            assert!(s.contains("len=7"));
            assert!(s.contains("len=8"));
        }
    }

    #[test]
    fn error_display_has_no_bytes() {
        let e = decode(&[0x61, 0xff]).unwrap_err();
        assert!(!e.to_string().to_lowercase().contains("ff"));
        let _: &dyn std::error::Error = &e;
        assert!(!e.to_string().is_empty());
    }

    fn arb_scalar() -> impl Strategy<Value = Value> {
        prop_oneof![
            any::<u64>().prop_map(Value::Uint),
            prop_oneof![
                Just(0u64),
                Just(23),
                Just(24),
                Just(255),
                Just(256),
                Just(65535),
                Just(65536),
                Just(u32::MAX as u64),
                Just(u32::MAX as u64 + 1),
                Just(u64::MAX)
            ]
            .prop_map(Value::Uint),
            proptest::collection::vec(any::<u8>(), 0..40).prop_map(Value::Bytes),
            proptest::collection::vec(any::<u8>(), 256..300).prop_map(Value::Bytes),
            ".{0,20}".prop_map(Value::Text),
            any::<bool>().prop_map(Value::Bool),
        ]
    }

    fn arb_key() -> impl Strategy<Value = Value> {
        prop_oneof![
            any::<u64>().prop_map(Value::Uint),
            (0u64..30).prop_map(Value::Uint),
            proptest::collection::vec(any::<u8>(), 0..6).prop_map(Value::Bytes),
            "[a-c]{0,3}".prop_map(Value::Text),
        ]
    }

    fn canon(pairs: Vec<(Value, Value)>) -> Value {
        let mut keyed: Vec<(Vec<u8>, (Value, Value))> = pairs
            .into_iter()
            .map(|(k, v)| (encode(&k).unwrap(), (k, v)))
            .collect();
        keyed.sort_by(|a, b| a.0.cmp(&b.0));
        keyed.dedup_by(|a, b| a.0 == b.0);
        Value::Map(keyed.into_iter().map(|(_, p)| p).collect())
    }

    fn arb_value() -> impl Strategy<Value = Value> {
        arb_scalar().prop_recursive(8, 64, 4, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
                proptest::collection::vec((arb_key(), inner), 0..4).prop_map(canon),
            ]
        })
    }

    #[test]
    fn encode_never_reallocates() {
        let mut values = vec![Value::Bool(true)];
        for n in [0, 23, 24, 255, 256, 65_535, 65_536, u32::MAX as u64] {
            values.push(u(n));
            values.push(u(n + 1));
            if n <= 65_536 {
                values.push(Value::Text("x".repeat(n as usize)));
                values.push(Value::Bytes(vec![7; n as usize]));
                values.push(Value::Array(vec![u(n); (n as usize).min(300)]));
            }
        }
        values.push(Value::Map(vec![(t("key"), Value::Array(values.clone()))]));
        for v in values {
            let enc = encode(&v).unwrap();
            assert_eq!(enc.len(), encoded_len(&v, 0));
            assert_eq!(enc.capacity(), enc.len());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn roundtrip_value(v in arb_value()) {
            let enc = encode(&v).unwrap();
            prop_assert_eq!(enc.len(), encoded_len(&v, 0));
            prop_assert_eq!(decode(&enc).unwrap(), v);
        }

        #[test]
        fn roundtrip_bytes(v in arb_value()) {
            let enc = encode(&v).unwrap();
            let again = encode(&decode(&enc).unwrap()).unwrap();
            prop_assert_eq!(again, enc);
        }

        #[test]
        fn encode_sorts_any_order(pairs in proptest::collection::vec((arb_key(), arb_scalar()), 0..6)) {
            let canonical = canon(pairs.clone());
            let mut seen = std::collections::HashSet::new();
            let uniq: Vec<_> = pairs.into_iter().filter(|(k, _)| seen.insert(encode(k).unwrap())).collect();
            let enc = encode(&Value::Map(uniq)).unwrap();
            prop_assert_eq!(decode(&enc).unwrap(), canonical);
        }

        #[test]
        fn arbitrary_bytes_never_panic(b in proptest::collection::vec(any::<u8>(), 0..200)) {
            if let Ok(v) = decode(&b) {
                prop_assert_eq!(encode(&v).unwrap(), b);
            }
        }

        #[test]
        fn mutated_valid_never_panics(
            v in arb_value(),
            idx in any::<prop::sample::Index>(),
            byte in any::<u8>(),
            op in 0u8..4,
        ) {
            let mut b = encode(&v).unwrap();
            let i = idx.index(b.len());
            match op {
                0 => b[i] = byte,
                1 => b[i] ^= 1 << (byte % 8),
                2 => b.truncate(i),
                _ => b.insert(i, byte),
            }
            if let Ok(v2) = decode(&b) {
                prop_assert_eq!(encode(&v2).unwrap(), b);
            }
        }
    }
}
