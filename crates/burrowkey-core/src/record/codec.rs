//! Shared pieces of the record and manifest codecs: the error type, the
//! store for unknown keys, and small helpers to read and build CBOR maps
//! whose keys are field names.

use std::collections::BTreeSet;
use std::fmt;

use zeroize::Zeroizing;

use crate::cbor::{self, Value};

/// Where in a record or manifest body a problem was found: the map
/// (`"record"`, `"item"`, `"field"`, `"manifest"`, `"entry"`, ...) and the
/// key within it. Never user data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Loc {
    pub map: &'static str,
    pub key: &'static str,
}

impl fmt::Display for Loc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.key.is_empty() {
            f.write_str(self.map)
        } else {
            write!(f, "{}.{}", self.map, self.key)
        }
    }
}

/// Why a record or manifest body was rejected. Carries no input bytes and
/// no user text, only static names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The CBOR layer rejected the bytes (FORMAT §12).
    Cbor(cbor::Error),
    /// The input or the encoding is larger than the format allows.
    TooLarge,
    /// The manifest declares `min_reader` above what this version reads
    /// (FORMAT §7). The user needs a newer burrowkey; nothing is damaged.
    NeedsNewerReader { min_reader: u64 },
    /// A required key is absent.
    MissingKey(Loc),
    /// A value has the wrong CBOR type.
    WrongType(Loc),
    /// A map of named keys has a key that is not a text string.
    NonTextKey(Loc),
    /// An ID or hash has the wrong number of bytes.
    WrongLength(Loc),
    /// A name, title or tag is empty or holds a control character, or a
    /// stored `url_host` is not in the form [`super::url_host`] produces.
    InvalidText(Loc),
    /// A string or byte value is longer than its limit.
    TooLong(Loc),
    /// A list or map has more elements than its limit.
    TooMany(Loc),
    /// A list holds the same thing twice.
    Duplicate(Loc),
    /// A list that must be in ascending order is not.
    NotSorted(Loc),
    /// A field's value does not have the CBOR type its kind requires.
    KindValueMismatch,
    /// `tombstone` is true but `item` is present.
    TombstoneMismatch,
    /// A value breaks a rule of the format; the text says which.
    Invalid(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Cbor(e) => write!(f, "{e}"),
            Error::TooLarge => f.write_str("record or manifest too large"),
            Error::NeedsNewerReader { min_reader } => {
                write!(
                    f,
                    "this vault needs a newer burrowkey (min_reader {min_reader})"
                )
            }
            Error::MissingKey(l) => write!(f, "missing key `{l}`"),
            Error::WrongType(l) => write!(f, "wrong type at `{l}`"),
            Error::NonTextKey(l) => write!(f, "non-text key in `{l}`"),
            Error::WrongLength(l) => write!(f, "wrong length at `{l}`"),
            Error::InvalidText(l) => write!(f, "invalid text at `{l}`"),
            Error::TooLong(l) => write!(f, "value too long at `{l}`"),
            Error::TooMany(l) => write!(f, "too many elements at `{l}`"),
            Error::Duplicate(l) => write!(f, "duplicate at `{l}`"),
            Error::NotSorted(l) => write!(f, "not in ascending order at `{l}`"),
            Error::KindValueMismatch => f.write_str("field value does not match its kind"),
            Error::TombstoneMismatch => f.write_str("tombstone with an item"),
            Error::Invalid(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for Error {}

/// Keys of a map that this version does not know, kept so that they are
/// written back unchanged (FORMAT §6 "Unknown record keys are preserved",
/// §7 "Unknown body keys are ignored and preserved").
///
/// Values may hold secrets: they are wiped on drop (by [`Value`]) and
/// `Debug` prints only how many keys there are.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct UnknownKeys(Vec<(String, Value)>);

impl UnknownKeys {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    /// The unknown key names, in canonical order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|(k, _)| k.as_str())
    }

    #[cfg(test)]
    pub(crate) fn from_pairs(pairs: Vec<(String, Value)>) -> Self {
        UnknownKeys(pairs)
    }
}

impl fmt::Debug for UnknownKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UnknownKeys({})", self.0.len())
    }
}

/// Read access to a CBOR map whose keys are field names.
pub(super) struct MapView<'a> {
    map: &'static str,
    pairs: &'a [(Value, Value)],
}

impl<'a> MapView<'a> {
    /// `v` must be a map with only text keys. `at` names `v` for errors.
    pub(super) fn new(v: &'a Value, map: &'static str, at: Loc) -> Result<Self, Error> {
        let pairs = v.as_map().ok_or(Error::WrongType(at))?;
        if pairs.iter().any(|(k, _)| k.as_text().is_none()) {
            return Err(Error::NonTextKey(Loc { map, key: "" }));
        }
        Ok(MapView { map, pairs })
    }

    pub(super) fn loc(&self, key: &'static str) -> Loc {
        Loc { map: self.map, key }
    }

    pub(super) fn opt(&self, key: &str) -> Option<&'a Value> {
        self.pairs
            .iter()
            .find(|(k, _)| k.as_text() == Some(key))
            .map(|(_, v)| v)
    }

    pub(super) fn req(&self, key: &'static str) -> Result<&'a Value, Error> {
        self.opt(key).ok_or(Error::MissingKey(self.loc(key)))
    }

    pub(super) fn uint(&self, key: &'static str) -> Result<u64, Error> {
        self.req(key)?
            .as_uint()
            .ok_or(Error::WrongType(self.loc(key)))
    }

    pub(super) fn boolean(&self, key: &'static str) -> Result<bool, Error> {
        self.req(key)?
            .as_bool()
            .ok_or(Error::WrongType(self.loc(key)))
    }

    pub(super) fn text(&self, key: &'static str) -> Result<String, Error> {
        text_of(self.req(key)?, self.loc(key))
    }

    pub(super) fn opt_text(&self, key: &'static str) -> Result<Option<String>, Error> {
        self.opt(key).map(|v| text_of(v, self.loc(key))).transpose()
    }

    pub(super) fn array(&self, key: &'static str) -> Result<&'a [Value], Error> {
        self.req(key)?
            .as_array()
            .ok_or(Error::WrongType(self.loc(key)))
    }

    pub(super) fn bytes_n<const N: usize>(&self, key: &'static str) -> Result<[u8; N], Error> {
        bytes_n(self.req(key)?, self.loc(key))
    }

    pub(super) fn opt_bytes_n<const N: usize>(
        &self,
        key: &'static str,
    ) -> Result<Option<[u8; N]>, Error> {
        self.opt(key).map(|v| bytes_n(v, self.loc(key))).transpose()
    }

    /// A list of text strings.
    pub(super) fn texts(&self, key: &'static str) -> Result<Vec<String>, Error> {
        let at = self.loc(key);
        self.array(key)?.iter().map(|v| text_of(v, at)).collect()
    }

    /// Every pair whose key is not in `known`, copied in canonical order.
    pub(super) fn unknown(&self, known: &[&str]) -> UnknownKeys {
        UnknownKeys(
            self.pairs
                .iter()
                .filter_map(|(k, v)| match k.as_text() {
                    Some(name) if !known.contains(&name) => Some((name.to_owned(), v.clone())),
                    _ => None,
                })
                .collect(),
        )
    }
}

pub(super) fn text_of(v: &Value, at: Loc) -> Result<String, Error> {
    v.as_text().map(str::to_owned).ok_or(Error::WrongType(at))
}

/// A byte string of exactly `N` bytes.
pub(super) fn bytes_n<const N: usize>(v: &Value, at: Loc) -> Result<[u8; N], Error> {
    let b = v.as_bytes().ok_or(Error::WrongType(at))?;
    b.try_into().map_err(|_| Error::WrongLength(at))
}

/// Builds a map of named keys; `encode` puts the pairs in canonical order.
pub(super) struct MapBuilder(Vec<(Value, Value)>);

impl MapBuilder {
    pub(super) fn new() -> Self {
        MapBuilder(Vec::new())
    }
    pub(super) fn put(&mut self, key: &str, v: Value) {
        self.0.push((Value::Text(key.to_owned()), v));
    }
    pub(super) fn put_opt(&mut self, key: &str, v: Option<Value>) {
        if let Some(v) = v {
            self.put(key, v);
        }
    }
    /// Adds the preserved unknown keys and returns the map.
    pub(super) fn finish(mut self, unknown: &UnknownKeys) -> Value {
        for (k, v) in &unknown.0 {
            self.0.push((Value::Text(k.clone()), v.clone()));
        }
        Value::Map(self.0)
    }
}

pub(super) fn text_value(s: &str) -> Value {
    Value::Text(s.to_owned())
}

pub(super) fn texts_value(list: &[String]) -> Value {
    Value::Array(list.iter().map(|s| text_value(s)).collect())
}

/// Canonical encoding, refused if longer than `max`. The buffer is wiped
/// on drop because a record holds secrets.
pub(super) fn encode_value(v: &Value, max: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    let out = Zeroizing::new(cbor::encode(v).map_err(Error::Cbor)?);
    if out.len() > max {
        return Err(Error::TooLarge);
    }
    Ok(out)
}

/// Rules for every name-like string (item type, field kind, title, project,
/// environment, tag, field name): not empty, at most `max` bytes of UTF-8,
/// and no control characters, which would let a stored name rewrite the
/// terminal when listed.
// SPEC: §6 and §7 set no rules for these strings; non-empty, a length cap
// and no control characters are additions.
pub(super) fn check_label(s: &str, max: usize, at: Loc) -> Result<(), Error> {
    if s.len() > max {
        return Err(Error::TooLong(at));
    }
    if s.is_empty() || s.chars().any(char::is_control) {
        return Err(Error::InvalidText(at));
    }
    Ok(())
}

pub(super) fn check_count(n: usize, max: usize, at: Loc) -> Result<(), Error> {
    if n > max {
        return Err(Error::TooMany(at));
    }
    Ok(())
}

/// Every element distinct.
pub(super) fn check_unique<T: Ord>(
    items: impl IntoIterator<Item = T>,
    at: Loc,
) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    for x in items {
        if !seen.insert(x) {
            return Err(Error::Duplicate(at));
        }
    }
    Ok(())
}

/// Strictly ascending; equal neighbours are reported as duplicates.
pub(super) fn check_ascending<T: Ord>(
    items: impl IntoIterator<Item = T>,
    at: Loc,
) -> Result<(), Error> {
    let mut prev: Option<T> = None;
    for x in items {
        if let Some(p) = &prev {
            match p.cmp(&x) {
                std::cmp::Ordering::Less => {}
                std::cmp::Ordering::Equal => return Err(Error::Duplicate(at)),
                std::cmp::Ordering::Greater => return Err(Error::NotSorted(at)),
            }
        }
        prev = Some(x);
    }
    Ok(())
}

/// `Debug` stand-in for user text: shows only its length.
pub(super) struct Redacted(pub(super) usize);

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} bytes>", self.0)
    }
}

pub(super) fn redact_opt(s: &Option<String>) -> Option<Redacted> {
    s.as_ref().map(|s| Redacted(s.len()))
}

pub(super) fn redact_list(list: &[String]) -> Vec<Redacted> {
    list.iter().map(|s| Redacted(s.len())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const AT: Loc = Loc { map: "m", key: "k" };

    #[test]
    fn labels() {
        assert!(check_label("ok name", 10, AT).is_ok());
        assert_eq!(check_label("", 10, AT), Err(Error::InvalidText(AT)));
        assert_eq!(check_label("a\nb", 10, AT), Err(Error::InvalidText(AT)));
        assert_eq!(
            check_label("a\u{1b}[2J", 10, AT),
            Err(Error::InvalidText(AT))
        );
        assert_eq!(check_label("a\u{9b}", 10, AT), Err(Error::InvalidText(AT)));
        assert_eq!(check_label("a\u{7f}", 10, AT), Err(Error::InvalidText(AT)));
        assert_eq!(check_label("abcdefghijk", 10, AT), Err(Error::TooLong(AT)));
        // The limit is in bytes: "é" is two.
        assert!(check_label("ééééé", 10, AT).is_ok());
        assert_eq!(check_label("éééééé", 10, AT), Err(Error::TooLong(AT)));
    }

    #[test]
    fn ordering_helpers() {
        assert!(check_ascending([1, 2, 3], AT).is_ok());
        assert_eq!(check_ascending([1, 1], AT), Err(Error::Duplicate(AT)));
        assert_eq!(check_ascending([2, 1], AT), Err(Error::NotSorted(AT)));
        assert!(check_unique([3, 1, 2], AT).is_ok());
        assert_eq!(check_unique([3, 1, 3], AT), Err(Error::Duplicate(AT)));
    }

    #[test]
    fn display_names_location_only() {
        let e = Error::MissingKey(Loc {
            map: "item",
            key: "title",
        });
        assert_eq!(e.to_string(), "missing key `item.title`");
        assert_eq!(
            Error::NeedsNewerReader { min_reader: 2 }.to_string(),
            "this vault needs a newer burrowkey (min_reader 2)"
        );
    }
}
