//! The plaintext of an object of kind 1, an item revision (FORMAT §6), and
//! the item it carries (PRODUCT §2).

use std::fmt;

use zeroize::{Zeroize, Zeroizing};

use super::codec::{
    bytes_n, check_count, check_label, check_unique, encode_value, redact_list, redact_opt,
    text_value, texts_value, Error, Loc, MapBuilder, MapView, Redacted, UnknownKeys,
};
use super::ids::{DeviceId, FieldId, ItemId, RevId};
use super::vv::VersionVector;
use super::{
    MAX_FIELDS, MAX_FIELD_VALUE_BYTES, MAX_KIND_BYTES, MAX_LABEL_BYTES, MAX_PARENTS,
    MAX_RECORD_BYTES, MAX_TAGS, MAX_TITLE_BYTES,
};
use crate::cbor::{self, Value};

const RECORD_KEYS: [&str; 8] = [
    "item_id",
    "rev_id",
    "vv",
    "parents",
    "author",
    "written_at",
    "tombstone",
    "item",
];
const ITEM_KEYS: [&str; 6] = ["type", "title", "project", "environment", "tags", "fields"];
const FIELD_KEYS: [&str; 4] = ["fid", "name", "kind", "value"];

/// The field kinds this version knows (PRODUCT §2).
pub const KNOWN_FIELD_KINDS: [&str; 5] = ["text", "secret", "url", "otp", "file"];

// ------------------------------------------------------------------ values

/// A field's kind and value together, so a kind can never carry the wrong
/// type of value. The contents are wiped on drop and never printed.
#[derive(Clone, PartialEq, Eq)]
pub enum FieldValue {
    /// `text`: shown in clear.
    Text(String),
    /// `secret`: masked unless revealed.
    Secret(String),
    /// `url`: its host is listed in the manifest overview.
    Url(String),
    /// `otp`: a TOTP seed or `otpauth://` URI.
    Otp(String),
    /// `file`: at most 1 MiB (FORMAT §6).
    File(Vec<u8>),
    /// A kind this version does not know, written by a newer one. Kept
    /// byte-for-byte so that editing other fields does not destroy it.
    /// Treat the value as secret.
    // SPEC: §6 and PRODUCT §2 do not say what a reader does with a field
    // kind it does not know. Records carry no version number of their own,
    // so rejecting would make every new kind a breaking change, and
    // dropping would lose data on the next edit; it is preserved instead.
    Unknown { kind: String, value: Value },
}

impl FieldValue {
    /// The kind as written in the record.
    pub fn kind(&self) -> &str {
        match self {
            FieldValue::Text(_) => "text",
            FieldValue::Secret(_) => "secret",
            FieldValue::Url(_) => "url",
            FieldValue::Otp(_) => "otp",
            FieldValue::File(_) => "file",
            FieldValue::Unknown { kind, .. } => kind,
        }
    }

    /// The value of a `text`, `secret`, `url` or `otp` field.
    pub fn as_text(&self) -> Option<&str> {
        match self {
            FieldValue::Text(s)
            | FieldValue::Secret(s)
            | FieldValue::Url(s)
            | FieldValue::Otp(s) => Some(s),
            _ => None,
        }
    }

    /// The contents of a `file` field.
    pub fn as_file(&self) -> Option<&[u8]> {
        match self {
            FieldValue::File(b) => Some(b),
            _ => None,
        }
    }

    fn from_parts(kind: &str, value: &Value) -> Result<FieldValue, Error> {
        let text = || {
            value
                .as_text()
                .map(str::to_owned)
                .ok_or(Error::KindValueMismatch)
        };
        Ok(match kind {
            "text" => FieldValue::Text(text()?),
            "secret" => FieldValue::Secret(text()?),
            "url" => FieldValue::Url(text()?),
            "otp" => FieldValue::Otp(text()?),
            "file" => FieldValue::File(value.as_bytes().ok_or(Error::KindValueMismatch)?.to_vec()),
            other => FieldValue::Unknown {
                kind: other.to_owned(),
                value: value.clone(),
            },
        })
    }

    fn to_value(&self) -> Value {
        match self {
            FieldValue::Text(s)
            | FieldValue::Secret(s)
            | FieldValue::Url(s)
            | FieldValue::Otp(s) => text_value(s),
            FieldValue::File(b) => Value::Bytes(b.clone()),
            FieldValue::Unknown { value, .. } => value.clone(),
        }
    }

    fn validate(&self) -> Result<(), Error> {
        let at = Loc {
            map: "field",
            key: "value",
        };
        match self {
            FieldValue::Text(s)
            | FieldValue::Secret(s)
            | FieldValue::Url(s)
            | FieldValue::Otp(s) => {
                // SPEC: §6 limits only `file` values to 1 MiB; text values get
                // the same limit here.
                if s.len() > MAX_FIELD_VALUE_BYTES {
                    return Err(Error::TooLong(at));
                }
            }
            FieldValue::File(b) => {
                if b.len() > MAX_FIELD_VALUE_BYTES {
                    return Err(Error::TooLong(at));
                }
            }
            FieldValue::Unknown { kind, .. } => {
                check_label(
                    kind,
                    MAX_KIND_BYTES,
                    Loc {
                        map: "field",
                        key: "kind",
                    },
                )?;
                // A known kind here would decode as that kind, or not at all.
                if KNOWN_FIELD_KINDS.contains(&kind.as_str()) {
                    return Err(Error::KindValueMismatch);
                }
                // The value is not limited beyond the record size: a newer
                // version decides what it may hold.
            }
        }
        Ok(())
    }

    fn debug_len(&self) -> Option<usize> {
        match self {
            FieldValue::Text(s)
            | FieldValue::Secret(s)
            | FieldValue::Url(s)
            | FieldValue::Otp(s) => Some(s.len()),
            FieldValue::File(b) => Some(b.len()),
            FieldValue::Unknown { .. } => None,
        }
    }
}

impl Drop for FieldValue {
    fn drop(&mut self) {
        match self {
            FieldValue::Text(s)
            | FieldValue::Secret(s)
            | FieldValue::Url(s)
            | FieldValue::Otp(s) => s.zeroize(),
            FieldValue::File(b) => b.zeroize(),
            // `Value` wipes itself.
            FieldValue::Unknown { kind, .. } => kind.zeroize(),
        }
    }
}

impl fmt::Debug for FieldValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.debug_len() {
            Some(n) => write!(f, "{}(<{n} bytes>)", self.kind()),
            None => f.write_str("unknown(<redacted>)"),
        }
    }
}

// ------------------------------------------------------------------ fields

/// `{ fid, name, kind, value }`.
#[derive(Clone, PartialEq, Eq)]
pub struct Field {
    /// Random, stable across revisions (§6).
    pub fid: FieldId,
    /// Unique within the item; how a field is addressed (`bur get github password`).
    pub name: String,
    pub value: FieldValue,
    pub(super) unknown: UnknownKeys,
}

impl Field {
    pub fn new(fid: FieldId, name: impl Into<String>, value: FieldValue) -> Self {
        Field {
            fid,
            name: name.into(),
            value,
            unknown: UnknownKeys::default(),
        }
    }

    pub fn kind(&self) -> &str {
        self.value.kind()
    }

    /// Keys of this field written by a newer version; kept on re-encode.
    pub fn unknown_keys(&self) -> &UnknownKeys {
        &self.unknown
    }

    fn from_value(v: &Value) -> Result<Field, Error> {
        let m = MapView::new(
            v,
            "field",
            Loc {
                map: "item",
                key: "fields",
            },
        )?;
        let fid = FieldId(m.bytes_n("fid")?);
        let name = m.text("name")?;
        let kind = m.text("kind")?;
        let value = FieldValue::from_parts(&kind, m.req("value")?)?;
        Ok(Field {
            fid,
            name,
            value,
            unknown: m.unknown(&FIELD_KEYS),
        })
    }

    fn to_value(&self) -> Value {
        let mut b = MapBuilder::new();
        b.put("fid", Value::Bytes(self.fid.0.to_vec()));
        b.put("name", text_value(&self.name));
        b.put("kind", text_value(self.kind()));
        b.put("value", self.value.to_value());
        b.finish(&self.unknown)
    }
}

impl Drop for Field {
    fn drop(&mut self) {
        self.name.zeroize();
    }
}

impl fmt::Debug for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Field")
            .field("fid", &self.fid)
            .field("name", &Redacted(self.name.len()))
            .field("value", &self.value)
            .field("unknown", &self.unknown)
            .finish()
    }
}

// ------------------------------------------------------------------ items

/// `{ type, title, project?, environment?, tags[], fields[] }` (§6, PRODUCT §2).
///
/// To edit an item, change a decoded `Item` in place: keys and fields
/// written by a newer version then survive the edit.
#[derive(Clone, PartialEq, Eq)]
pub struct Item {
    /// `login`, `token`, `env`, `ssh`, `database`, `file`, `note`, or a type
    /// from a newer version. Only picks starting fields and display.
    pub item_type: String,
    pub title: String,
    pub project: Option<String>,
    pub environment: Option<String>,
    /// A set: no duplicates. Order is kept as written.
    pub tags: Vec<String>,
    /// In display order. `fid`s and names are unique within the item.
    pub fields: Vec<Field>,
    pub(super) unknown: UnknownKeys,
}

impl Item {
    pub fn new(item_type: impl Into<String>, title: impl Into<String>) -> Self {
        Item {
            item_type: item_type.into(),
            title: title.into(),
            project: None,
            environment: None,
            tags: Vec::new(),
            fields: Vec::new(),
            unknown: UnknownKeys::default(),
        }
    }

    /// The field with this exact name.
    pub fn field(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.name == name)
    }

    /// Keys of this item written by a newer version; kept on re-encode.
    pub fn unknown_keys(&self) -> &UnknownKeys {
        &self.unknown
    }

    /// Every rule in the module documentation that applies to an item.
    pub fn validate(&self) -> Result<(), Error> {
        check_summary(
            "item",
            &self.item_type,
            &self.title,
            &self.project,
            &self.environment,
            &self.tags,
        )?;
        let fields = Loc {
            map: "item",
            key: "fields",
        };
        check_count(self.fields.len(), MAX_FIELDS, fields)?;
        for f in &self.fields {
            check_label(
                &f.name,
                MAX_LABEL_BYTES,
                Loc {
                    map: "field",
                    key: "name",
                },
            )?;
            f.value.validate()?;
        }
        // SPEC: §6 says `fid` is random but not that it is unique; two fields
        // with one ID, or one name, could not be told apart. Both rejected.
        check_unique(
            self.fields.iter().map(|f| f.fid),
            Loc {
                map: "field",
                key: "fid",
            },
        )?;
        check_unique(
            self.fields.iter().map(|f| f.name.as_str()),
            Loc {
                map: "field",
                key: "name",
            },
        )?;
        Ok(())
    }

    fn from_value(v: &Value) -> Result<Item, Error> {
        let m = MapView::new(
            v,
            "item",
            Loc {
                map: "record",
                key: "item",
            },
        )?;
        Ok(Item {
            item_type: m.text("type")?,
            title: m.text("title")?,
            project: m.opt_text("project")?,
            environment: m.opt_text("environment")?,
            tags: m.texts("tags")?,
            fields: m
                .array("fields")?
                .iter()
                .map(Field::from_value)
                .collect::<Result<Vec<_>, _>>()?,
            unknown: m.unknown(&ITEM_KEYS),
        })
    }

    fn to_value(&self) -> Value {
        let mut b = MapBuilder::new();
        b.put("type", text_value(&self.item_type));
        b.put("title", text_value(&self.title));
        b.put_opt("project", self.project.as_deref().map(text_value));
        b.put_opt("environment", self.environment.as_deref().map(text_value));
        b.put("tags", texts_value(&self.tags));
        b.put(
            "fields",
            Value::Array(self.fields.iter().map(Field::to_value).collect()),
        );
        b.finish(&self.unknown)
    }
}

/// Rules shared by an item and its manifest overview.
pub(super) fn check_summary(
    map: &'static str,
    item_type: &str,
    title: &str,
    project: &Option<String>,
    environment: &Option<String>,
    tags: &[String],
) -> Result<(), Error> {
    check_label(item_type, MAX_KIND_BYTES, Loc { map, key: "type" })?;
    check_label(title, MAX_TITLE_BYTES, Loc { map, key: "title" })?;
    if let Some(p) = project {
        check_label(
            p,
            MAX_LABEL_BYTES,
            Loc {
                map,
                key: "project",
            },
        )?;
    }
    if let Some(e) = environment {
        check_label(
            e,
            MAX_LABEL_BYTES,
            Loc {
                map,
                key: "environment",
            },
        )?;
    }
    let at = Loc { map, key: "tags" };
    check_count(tags.len(), MAX_TAGS, at)?;
    for t in tags {
        check_label(t, MAX_LABEL_BYTES, at)?;
    }
    // SPEC: tags are a set; a duplicate is rejected rather than merged, so
    // decoding never changes what was written.
    check_unique(tags.iter(), at)
}

impl Drop for Item {
    fn drop(&mut self) {
        self.item_type.zeroize();
        self.title.zeroize();
        self.project.zeroize();
        self.environment.zeroize();
        self.tags.zeroize();
    }
}

impl fmt::Debug for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Item")
            .field("item_type", &Redacted(self.item_type.len()))
            .field("title", &Redacted(self.title.len()))
            .field("project", &redact_opt(&self.project))
            .field("environment", &redact_opt(&self.environment))
            .field("tags", &redact_list(&self.tags))
            .field("fields", &self.fields)
            .field("unknown", &self.unknown)
            .finish()
    }
}

// ------------------------------------------------------------------ records

/// The record of an item revision (FORMAT §6).
///
/// `item` is `None` exactly when the revision is a tombstone; the encoded
/// `tombstone` key is derived from it.
#[derive(Clone, PartialEq, Eq)]
pub struct Record {
    pub item_id: ItemId,
    pub rev_id: RevId,
    pub vv: VersionVector,
    /// The revisions this one replaces; empty for the first.
    pub parents: Vec<RevId>,
    pub author: DeviceId,
    /// Unix seconds; display only, never decides a merge.
    pub written_at: u64,
    pub item: Option<Item>,
    pub(super) unknown: UnknownKeys,
}

impl Record {
    pub(super) fn new(
        item_id: ItemId,
        rev_id: RevId,
        vv: VersionVector,
        parents: Vec<RevId>,
        author: DeviceId,
        written_at: u64,
        item: Option<Item>,
    ) -> Self {
        Record {
            item_id,
            rev_id,
            vv,
            parents,
            author,
            written_at,
            item,
            unknown: UnknownKeys::default(),
        }
    }

    pub fn is_tombstone(&self) -> bool {
        self.item.is_none()
    }

    /// Record keys written by a newer version. They are kept when this
    /// record is re-encoded, and not copied into a new revision.
    pub fn unknown_keys(&self) -> &UnknownKeys {
        &self.unknown
    }

    /// Every rule in the module documentation that applies to a record.
    pub fn validate(&self) -> Result<(), Error> {
        self.vv.validate(Loc {
            map: "record",
            key: "vv",
        })?;
        // SPEC: §6 implies but does not state that the author's own counter
        // is in the vector (it was just increased).
        if self.vv.get(&self.author) == 0 {
            return Err(Error::Invalid("author has no counter in vv"));
        }
        let parents = Loc {
            map: "record",
            key: "parents",
        };
        check_count(self.parents.len(), MAX_PARENTS, parents)?;
        check_unique(self.parents.iter(), parents)?;
        if self.parents.contains(&self.rev_id) {
            return Err(Error::Invalid("revision is its own parent"));
        }
        match &self.item {
            Some(item) => item.validate(),
            // SPEC: a tombstone deletes an existing revision, so it has a
            // parent; §6 does not say so.
            None if self.parents.is_empty() => Err(Error::Invalid("tombstone without a parent")),
            None => Ok(()),
        }
    }

    /// The record as canonical CBOR (§12), after [`Record::validate`]. The
    /// buffer holds secrets and is wiped on drop.
    pub fn to_cbor_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.validate()?;
        encode_value(&self.to_value(), MAX_RECORD_BYTES)
    }

    /// Strict decode: the CBOR subset of §12, every key of §6 with the right
    /// type, then [`Record::validate`]. Unknown keys are kept, so
    /// `to_cbor_bytes` gives back exactly `bytes`.
    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Record, Error> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(Error::TooLarge);
        }
        let v = cbor::decode(bytes).map_err(Error::Cbor)?;
        let r = Record::from_value(&v)?;
        r.validate()?;
        Ok(r)
    }

    fn from_value(v: &Value) -> Result<Record, Error> {
        let m = MapView::new(
            v,
            "record",
            Loc {
                map: "record",
                key: "",
            },
        )?;
        let item_id = ItemId(m.bytes_n("item_id")?);
        let rev_id = RevId(m.bytes_n("rev_id")?);
        let vv = VersionVector::from_value(m.req("vv")?, m.loc("vv"))?;
        let parents_at = m.loc("parents");
        let parents = m
            .array("parents")?
            .iter()
            .map(|p| bytes_n(p, parents_at).map(RevId))
            .collect::<Result<Vec<_>, _>>()?;
        let author = DeviceId(m.bytes_n("author")?);
        let written_at = m.uint("written_at")?;
        let item = match (m.boolean("tombstone")?, m.opt("item")) {
            (false, Some(v)) => Some(Item::from_value(v)?),
            (false, None) => return Err(Error::MissingKey(m.loc("item"))),
            (true, None) => None,
            (true, Some(_)) => return Err(Error::TombstoneMismatch),
        };
        Ok(Record {
            item_id,
            rev_id,
            vv,
            parents,
            author,
            written_at,
            item,
            unknown: m.unknown(&RECORD_KEYS),
        })
    }

    fn to_value(&self) -> Value {
        let mut b = MapBuilder::new();
        b.put("item_id", Value::Bytes(self.item_id.0.to_vec()));
        b.put("rev_id", Value::Bytes(self.rev_id.0.to_vec()));
        b.put("vv", self.vv.to_value());
        b.put(
            "parents",
            Value::Array(
                self.parents
                    .iter()
                    .map(|p| Value::Bytes(p.0.to_vec()))
                    .collect(),
            ),
        );
        b.put("author", Value::Bytes(self.author.0.to_vec()));
        b.put("written_at", Value::Uint(self.written_at));
        b.put("tombstone", Value::Bool(self.item.is_none()));
        b.put_opt("item", self.item.as_ref().map(Item::to_value));
        b.finish(&self.unknown)
    }
}

impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Record")
            .field("item_id", &self.item_id)
            .field("rev_id", &self.rev_id)
            .field("vv", &self.vv)
            .field("parents", &self.parents)
            .field("author", &self.author)
            .field("written_at", &self.written_at)
            .field("item", &self.item)
            .field("unknown", &self.unknown)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::testutil::*;
    use proptest::prelude::*;

    fn loc(map: &'static str, key: &'static str) -> Loc {
        Loc { map, key }
    }

    fn sample() -> Record {
        let vv = VersionVector::from_counters([(dev(1), 2), (dev(2), 1)]).unwrap();
        Record::new(
            item_id(1),
            rev(2),
            vv,
            vec![rev(1)],
            dev(1),
            1_765_497_600,
            Some(login()),
        )
    }

    /// Every kind, every optional key, and unknown keys at the record, item
    /// and field levels plus an unknown field kind.
    fn vector_record() -> Record {
        let mut item = login();
        item.environment = Some("prod".into());
        item.fields.push(Field::new(
            fid(6),
            "passkey",
            FieldValue::Unknown {
                kind: "passkey".into(),
                value: Value::Bytes(vec![1, 2, 3]),
            },
        ));
        item.fields[0].unknown = unknown(vec![("x_hidden".into(), Value::Bool(false))]);
        item.unknown = unknown(vec![("x_icon".into(), Value::Text("gh".into()))]);
        let mut r = sample();
        r.item = Some(item);
        r.unknown = unknown(vec![("x_note".into(), Value::Uint(1))]);
        r
    }

    const RECORD_VECTOR: &str = concat!(
        "a9627676a2500101010101010101010101010101010102500202020202020202020202020202020201646974656da764",
        "746167738264636f6465633266616474797065656c6f67696e657469746c6566476974487562666669656c647386a563",
        "66696450f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1646b696e646474657874646e616d6568757365726e616d656576616c",
        "7565676f63746f63617468785f68696464656ef4a46366696450f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2646b696e6466",
        "736563726574646e616d656870617373776f72646576616c75656e68756e746572322d73656b726974a46366696450f3",
        "f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3646b696e646375726c646e616d656375726c6576616c7565782868747470733a2f",
        "2f4f63746f3a7077404769744875622e636f6d3a3434332f6c6f67696e3f783d31a46366696450f4f4f4f4f4f4f4f4f4",
        "f4f4f4f4f4f4f4646b696e64636f7470646e616d65636f74706576616c7565782d6f7470617574683a2f2f746f74702f",
        "4769744875623f7365637265743d4a425357593344504548504b33505850a46366696450f5f5f5f5f5f5f5f5f5f5f5f5",
        "f5f5f5f5646b696e646466696c65646e616d65636b65796576616c756544deadbeefa46366696450f6f6f6f6f6f6f6f6",
        "f6f6f6f6f6f6f6f6646b696e6467706173736b6579646e616d6567706173736b65796576616c75654301020366785f69",
        "636f6e6267686770726f6a65637464776f726b6b656e7669726f6e6d656e746470726f6466617574686f725001010101",
        "010101010101010101010101667265765f6964500202020202020202020202020202020266785f6e6f74650167697465",
        "6d5f6964501111111111111111111111111111111167706172656e747381500101010101010101010101010101010169",
        "746f6d6273746f6e65f46a7772697474656e5f61741a693b5b00",
    );
    const TOMBSTONE_VECTOR: &str = concat!(
        "a7627676a150010101010101010101010101010101010366617574686f72500101010101010101010101010101010166",
        "7265765f69645003030303030303030303030303030303676974656d5f69645011111111111111111111111111111111",
        "67706172656e747381500202020202020202020202020202020269746f6d6273746f6e65f56a7772697474656e5f6174",
        "1a693cac80",
    );

    fn tombstone() -> Record {
        let vv = VersionVector::from_counters([(dev(1), 3)]).unwrap();
        Record::new(
            item_id(1),
            rev(3),
            vv,
            vec![rev(2)],
            dev(1),
            1_765_584_000,
            None,
        )
    }

    #[test]
    fn record_pinned_vectors() {
        for (r, pinned) in [
            (vector_record(), RECORD_VECTOR),
            (tombstone(), TOMBSTONE_VECTOR),
        ] {
            let bytes = r.to_cbor_bytes().unwrap();
            assert_eq!(hex::encode(&*bytes), pinned, "encoding changed");
            let back = Record::from_cbor_bytes(&hex::decode(pinned).unwrap()).unwrap();
            assert_eq!(back, r);
        }
        let back = Record::from_cbor_bytes(&hex::decode(RECORD_VECTOR).unwrap()).unwrap();
        assert_eq!(back.unknown_keys().names().collect::<Vec<_>>(), ["x_note"]);
        let item = back.item.as_ref().unwrap();
        assert_eq!(item.unknown_keys().names().collect::<Vec<_>>(), ["x_icon"]);
        assert_eq!(item.fields[0].unknown_keys().len(), 1);
        assert_eq!(item.field("passkey").unwrap().kind(), "passkey");
        assert_eq!(
            item.field("password").unwrap().value.as_text(),
            Some("hunter2-sekrit")
        );
        assert_eq!(
            item.field("key").unwrap().value.as_file(),
            Some(&[0xde, 0xad, 0xbe, 0xef][..])
        );
        assert!(!back.is_tombstone());
        assert!(
            Record::from_cbor_bytes(&hex::decode(TOMBSTONE_VECTOR).unwrap())
                .unwrap()
                .is_tombstone()
        );
    }

    // ---- editing the encoded form

    fn field(v: &mut Value, i: usize) -> &mut Value {
        elem(get(get(v, "item"), "fields"), i)
    }

    fn decode_edited(edit: impl FnOnce(&mut Value)) -> Result<Record, Error> {
        let mut v = sample().to_value();
        edit(&mut v);
        Record::from_cbor_bytes(&cbor::encode(&v).unwrap())
    }

    #[test]
    fn record_rejects_missing_keys() {
        for key in [
            "item_id",
            "rev_id",
            "vv",
            "parents",
            "author",
            "written_at",
            "tombstone",
            "item",
        ] {
            assert_eq!(
                decode_edited(|v| remove(v, key)),
                Err(Error::MissingKey(loc("record", key))),
                "{key}"
            );
        }
        for key in ["type", "title", "tags", "fields"] {
            assert_eq!(
                decode_edited(|v| remove(get(v, "item"), key)),
                Err(Error::MissingKey(loc("item", key)))
            );
        }
        for key in ["fid", "name", "kind", "value"] {
            assert_eq!(
                decode_edited(|v| remove(field(v, 0), key)),
                Err(Error::MissingKey(loc("field", key)))
            );
        }
        // Optional keys may be absent.
        assert!(decode_edited(|v| remove(get(v, "item"), "project")).is_ok());
    }

    #[test]
    fn record_rejects_wrong_types() {
        type Edit = fn(&mut Value);
        let cases: Vec<(Edit, Loc)> = vec![
            (|v| *get(v, "item_id") = text("x"), loc("record", "item_id")),
            (
                |v| *get(v, "vv") = Value::Array(vec![]),
                loc("record", "vv"),
            ),
            (
                |v| *get(v, "parents") = Value::Map(vec![]),
                loc("record", "parents"),
            ),
            (
                |v| *get(v, "parents") = Value::Array(vec![text("p")]),
                loc("record", "parents"),
            ),
            (
                |v| *get(v, "written_at") = text("now"),
                loc("record", "written_at"),
            ),
            (
                |v| *get(v, "tombstone") = Value::Uint(0),
                loc("record", "tombstone"),
            ),
            (
                |v| *get(v, "item") = Value::Array(vec![]),
                loc("record", "item"),
            ),
            (
                |v| *get(get(v, "item"), "title") = Value::Bytes(b"t".to_vec()),
                loc("item", "title"),
            ),
            (
                |v| *get(get(v, "item"), "project") = Value::Uint(1),
                loc("item", "project"),
            ),
            (
                |v| *get(get(v, "item"), "tags") = Value::Array(vec![Value::Uint(1)]),
                loc("item", "tags"),
            ),
            (|v| *field(v, 0) = text("f"), loc("item", "fields")),
            (
                |v| *get(field(v, 0), "name") = Value::Uint(1),
                loc("field", "name"),
            ),
            (
                |v| *get(field(v, 0), "kind") = Value::Bool(true),
                loc("field", "kind"),
            ),
        ];
        for (edit, at) in cases {
            assert_eq!(decode_edited(edit), Err(Error::WrongType(at)), "{at}");
        }
        // The top level must be a map.
        let arr = cbor::encode(&Value::Array(vec![])).unwrap();
        assert_eq!(
            Record::from_cbor_bytes(&arr),
            Err(Error::WrongType(loc("record", "")))
        );
    }

    #[test]
    fn record_rejects_wrong_id_lengths() {
        let b = |n: usize| Value::Bytes(vec![7; n]);
        assert_eq!(
            decode_edited(|v| *get(v, "item_id") = b(15)),
            Err(Error::WrongLength(loc("record", "item_id")))
        );
        assert_eq!(
            decode_edited(|v| *get(v, "rev_id") = b(17)),
            Err(Error::WrongLength(loc("record", "rev_id")))
        );
        assert_eq!(
            decode_edited(|v| *get(v, "author") = b(0)),
            Err(Error::WrongLength(loc("record", "author")))
        );
        assert_eq!(
            decode_edited(|v| *get(v, "parents") = Value::Array(vec![b(32)])),
            Err(Error::WrongLength(loc("record", "parents")))
        );
        assert_eq!(
            decode_edited(|v| *get(field(v, 0), "fid") = b(15)),
            Err(Error::WrongLength(loc("field", "fid")))
        );
        assert_eq!(
            decode_edited(|v| *get(v, "vv") = Value::Map(vec![(b(15), Value::Uint(1))])),
            Err(Error::WrongLength(loc("record", "vv")))
        );
    }

    #[test]
    fn record_rejects_non_text_keys() {
        assert_eq!(
            decode_edited(|v| pairs(v).push((Value::Uint(1), Value::Uint(1)))),
            Err(Error::NonTextKey(loc("record", "")))
        );
        assert_eq!(
            decode_edited(|v| pairs(get(v, "item")).push((Value::Bytes(vec![1]), Value::Uint(1)))),
            Err(Error::NonTextKey(loc("item", "")))
        );
        assert_eq!(
            decode_edited(|v| pairs(field(v, 0)).push((Value::Uint(0), Value::Uint(1)))),
            Err(Error::NonTextKey(loc("field", "")))
        );
    }

    #[test]
    fn record_rejects_duplicates() {
        let dup_fid = |v: &mut Value| *get(field(v, 1), "fid") = Value::Bytes(fid(1).0.to_vec());
        assert_eq!(
            decode_edited(dup_fid),
            Err(Error::Duplicate(loc("field", "fid")))
        );
        let dup_name = |v: &mut Value| *get(field(v, 1), "name") = text("username");
        assert_eq!(
            decode_edited(dup_name),
            Err(Error::Duplicate(loc("field", "name")))
        );
        let dup_tag =
            |v: &mut Value| *get(get(v, "item"), "tags") = Value::Array(vec![text("a"), text("a")]);
        assert_eq!(
            decode_edited(dup_tag),
            Err(Error::Duplicate(loc("item", "tags")))
        );
        let p = Value::Bytes(rev(1).0.to_vec());
        let dup_parent =
            |v: &mut Value| *get(v, "parents") = Value::Array(vec![p.clone(), p.clone()]);
        assert_eq!(
            decode_edited(dup_parent),
            Err(Error::Duplicate(loc("record", "parents")))
        );
        // Encoding checks the same rules.
        let mut r = sample();
        let mut item = login();
        item.fields[1].fid = item.fields[0].fid;
        r.item = Some(item);
        assert_eq!(
            r.to_cbor_bytes().map(|_| ()),
            Err(Error::Duplicate(loc("field", "fid")))
        );
    }

    #[test]
    fn field_kinds_and_values() {
        // Known kinds need the right value type.
        for (i, wrong) in [
            (0, Value::Bytes(vec![1])),
            (1, Value::Uint(5)),
            (2, Value::Bool(true)),
            (3, Value::Array(vec![])),
        ] {
            assert_eq!(
                decode_edited(|v| *get(field(v, i), "value") = wrong),
                Err(Error::KindValueMismatch)
            );
        }
        assert_eq!(
            decode_edited(|v| *get(field(v, 4), "value") = text("not bytes")),
            Err(Error::KindValueMismatch)
        );
        // A kind this version does not know is kept, with any value.
        let future = Value::Map(vec![
            (text("alg"), Value::Uint(7)),
            (text("pub"), Value::Bytes(vec![9; 4])),
        ]);
        let mut v = sample().to_value();
        *get(field(&mut v, 1), "kind") = text("passkey");
        *get(field(&mut v, 1), "value") = future.clone();
        let bytes = cbor::encode(&v).unwrap();
        let r = Record::from_cbor_bytes(&bytes).unwrap();
        let f = &r.item.as_ref().unwrap().fields[1];
        assert_eq!(
            f.value,
            FieldValue::Unknown {
                kind: "passkey".into(),
                value: future
            }
        );
        assert_eq!(&*r.to_cbor_bytes().unwrap(), &bytes[..]);
        // An Unknown value may not claim a known kind.
        let mut r = sample();
        let mut item = login();
        item.fields[0].value = FieldValue::Unknown {
            kind: "text".into(),
            value: Value::Uint(1),
        };
        r.item = Some(item);
        assert_eq!(r.validate(), Err(Error::KindValueMismatch));
        // Kind names follow the name rules.
        assert_eq!(
            decode_edited(|v| *get(field(v, 0), "kind") = text("")),
            Err(Error::InvalidText(loc("field", "kind")))
        );
    }

    #[test]
    fn field_value_size_limits() {
        let mut r = sample();
        let mut item = login();
        item.fields[4].value = FieldValue::File(vec![0xab; MAX_FIELD_VALUE_BYTES]);
        r.item = Some(item.clone());
        let bytes = r.to_cbor_bytes().expect("exactly 1 MiB is allowed");
        assert_eq!(Record::from_cbor_bytes(&bytes).unwrap(), r);

        item.fields[4].value = FieldValue::File(vec![0xab; MAX_FIELD_VALUE_BYTES + 1]);
        r.item = Some(item.clone());
        assert_eq!(r.validate(), Err(Error::TooLong(loc("field", "value"))));
        let over = cbor::encode(&r.to_value()).unwrap();
        assert_eq!(
            Record::from_cbor_bytes(&over),
            Err(Error::TooLong(loc("field", "value")))
        );

        item.fields[4].value = FieldValue::File(vec![]);
        item.fields[1].value = FieldValue::Secret("s".repeat(MAX_FIELD_VALUE_BYTES + 1));
        r.item = Some(item);
        assert_eq!(r.validate(), Err(Error::TooLong(loc("field", "value"))));

        assert_eq!(
            Record::from_cbor_bytes(&vec![0; MAX_RECORD_BYTES + 1]),
            Err(Error::TooLarge)
        );
    }

    #[test]
    fn record_tombstone_rules() {
        assert_eq!(
            decode_edited(|v| *get(v, "tombstone") = Value::Bool(true)),
            Err(Error::TombstoneMismatch)
        );
        let orphan = |v: &mut Value| {
            *get(v, "tombstone") = Value::Bool(true);
            remove(v, "item");
            *get(v, "parents") = Value::Array(vec![]);
        };
        assert_eq!(
            decode_edited(orphan),
            Err(Error::Invalid("tombstone without a parent"))
        );
        let ok = |v: &mut Value| {
            *get(v, "tombstone") = Value::Bool(true);
            remove(v, "item");
        };
        assert!(decode_edited(ok).unwrap().is_tombstone());
    }

    #[test]
    fn record_identity_rules() {
        let not_author = |v: &mut Value| *get(v, "author") = Value::Bytes(dev(9).0.to_vec());
        assert_eq!(
            decode_edited(not_author),
            Err(Error::Invalid("author has no counter in vv"))
        );
        let zero = |v: &mut Value| {
            *get(v, "vv") = Value::Map(vec![(Value::Bytes(dev(1).0.to_vec()), Value::Uint(0))])
        };
        assert_eq!(
            decode_edited(zero),
            Err(Error::Invalid("version vector counter is zero"))
        );
        let own_parent = |v: &mut Value| {
            *get(v, "parents") = Value::Array(vec![Value::Bytes(rev(2).0.to_vec())])
        };
        assert_eq!(
            decode_edited(own_parent),
            Err(Error::Invalid("revision is its own parent"))
        );
        let many = |v: &mut Value| {
            *get(v, "parents") = Value::Array(
                (0..=MAX_PARENTS as u8)
                    .map(|i| Value::Bytes(vec![i | 0x80; 16]))
                    .collect(),
            )
        };
        assert_eq!(
            decode_edited(many),
            Err(Error::TooMany(loc("record", "parents")))
        );
    }

    #[test]
    fn item_text_rules() {
        let check = |edit: fn(&mut Item), want: Error| {
            let mut r = sample();
            let mut item = login();
            edit(&mut item);
            r.item = Some(item);
            assert_eq!(r.validate(), Err(want));
            let encoded = cbor::encode(&r.to_value()).unwrap();
            assert_eq!(Record::from_cbor_bytes(&encoded), Err(want));
        };
        check(
            |i| i.title = String::new(),
            Error::InvalidText(loc("item", "title")),
        );
        check(
            |i| i.title = "a\u{1b}]0;pwned\u{7}".into(),
            Error::InvalidText(loc("item", "title")),
        );
        check(
            |i| i.title = "t".repeat(MAX_TITLE_BYTES + 1),
            Error::TooLong(loc("item", "title")),
        );
        check(
            |i| i.item_type = String::new(),
            Error::InvalidText(loc("item", "type")),
        );
        check(
            |i| i.item_type = "t".repeat(MAX_KIND_BYTES + 1),
            Error::TooLong(loc("item", "type")),
        );
        check(
            |i| i.project = Some(String::new()),
            Error::InvalidText(loc("item", "project")),
        );
        check(
            |i| i.environment = Some("a\nb".into()),
            Error::InvalidText(loc("item", "environment")),
        );
        check(
            |i| i.tags = vec!["ok".into(), "bad\ttag".into()],
            Error::InvalidText(loc("item", "tags")),
        );
        check(
            |i| i.tags = (0..=MAX_TAGS).map(|n| n.to_string()).collect(),
            Error::TooMany(loc("item", "tags")),
        );
        check(
            |i| i.fields[0].name = String::new(),
            Error::InvalidText(loc("field", "name")),
        );
        check(
            |i| {
                i.fields = (0..=MAX_FIELDS)
                    .map(|n| {
                        Field::new(
                            FieldId([0; 16]),
                            n.to_string(),
                            FieldValue::Text(String::new()),
                        )
                    })
                    .collect()
            },
            Error::TooMany(loc("item", "fields")),
        );
        // Values may hold anything, newlines included.
        let mut r = sample();
        let mut item = login();
        item.fields[1].value = FieldValue::Secret("line 1\nline 2\u{0}".into());
        r.item = Some(item);
        assert!(r.validate().is_ok());
    }

    #[test]
    fn debug_and_errors_hide_user_data() {
        let r = vector_record();
        let shown = format!("{r:?} {r:#?}");
        for secret in [
            "hunter2", "octocat", "GitHub", "work", "prod", "code", "username", "password",
            "JBSWY3DP", "deadbeef", "222, 173", "login", "gh", "passkey",
        ] {
            assert!(!shown.contains(secret), "Debug shows {secret}");
        }
        assert!(shown.contains("secret(<14 bytes>)"));
        assert!(shown.contains(&rev(2).to_hex()), "IDs are shown");

        // A decode error caused by a secret value does not echo it.
        let e = decode_edited(|v| *get(field(v, 1), "value") = Value::Bytes(b"hunter2".to_vec()))
            .unwrap_err();
        assert!(!format!("{e} {e:?}").contains("hunter2"));
    }

    #[test]
    fn record_unknown_keys_survive_decode_encode() {
        let mut v = sample().to_value();
        pairs(&mut v).push((
            text("zz_future"),
            Value::Array(vec![Value::Uint(1), text("hunter3")]),
        ));
        pairs(get(&mut v, "item")).push((text("notes"), text("kept")));
        pairs(field(&mut v, 2)).push((text("autofill"), Value::Bool(true)));
        let bytes = cbor::encode(&v).unwrap();
        let r = Record::from_cbor_bytes(&bytes).unwrap();
        assert_eq!(r.unknown_keys().names().collect::<Vec<_>>(), ["zz_future"]);
        assert_eq!(&*r.to_cbor_bytes().unwrap(), &bytes[..]);
        assert!(!format!("{r:?}").contains("hunter3"));
    }

    fn mutate(mut b: Vec<u8>, idx: prop::sample::Index, byte: u8, op: u8) -> Vec<u8> {
        let i = idx.index(b.len());
        match op {
            0 => b[i] = byte,
            1 => b[i] ^= 1 << (byte % 8),
            2 => b.truncate(i),
            _ => b.insert(i, byte),
        }
        b
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn record_roundtrip(r in arb_record()) {
            let bytes = r.to_cbor_bytes().unwrap();
            let back = Record::from_cbor_bytes(&bytes).unwrap();
            prop_assert_eq!(&back, &r);
            prop_assert_eq!(&*back.to_cbor_bytes().unwrap(), &*bytes);
        }

        #[test]
        fn record_decode_then_encode_is_identity(
            r in arb_record(),
            idx in any::<prop::sample::Index>(),
            byte in any::<u8>(),
            op in 0u8..4,
        ) {
            let b = mutate(r.to_cbor_bytes().unwrap().to_vec(), idx, byte, op);
            if let Ok(r2) = Record::from_cbor_bytes(&b) {
                prop_assert_eq!(&*r2.to_cbor_bytes().unwrap(), &b[..]);
            }
        }

        #[test]
        fn record_arbitrary_bytes_never_panic(b in proptest::collection::vec(any::<u8>(), 0..300)) {
            if let Ok(r) = Record::from_cbor_bytes(&b) {
                prop_assert_eq!(&*r.to_cbor_bytes().unwrap(), &b[..]);
            }
        }
    }
}
