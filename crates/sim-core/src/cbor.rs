//! Deterministic DAG-CBOR serialization and deserialization (`ciborium`).
//!
//! Enforces RFC 8949 §4.2 / IPLD DAG-CBOR canonicalization rules:
//! - Definite-length encodings for all arrays, maps, and strings
//! - Map keys sorted strictly by shortest encoded byte length, then lexicographically
//! - Non-finite floating-point numbers (`NaN`, `±Inf`) rejected
//! - Trailing unconsumed bytes rejected on decode

use std::cmp::Ordering;
use std::io::Cursor;

use ciborium::Value;
use serde::Serialize;
use serde::de::DeserializeOwned;
use thiserror::Error;

/// Errors encountered during deterministic DAG-CBOR encoding or decoding.
#[derive(Debug, Error)]
pub enum WireError {
    #[error("DAG-CBOR value conversion failed: {0}")]
    ValueConversion(String),
    #[error("DAG-CBOR serialization failed: {0}")]
    Encode(String),
    #[error("DAG-CBOR deserialization failed: {0}")]
    Decode(String),
    #[error("non-finite floating point value is forbidden in DAG-CBOR")]
    NonFiniteFloat,
    #[error("duplicate map key encountered in DAG-CBOR encoding")]
    DuplicateMapKey,
    #[error("trailing bytes ({0} remaining) after DAG-CBOR value")]
    TrailingBytes(usize),
}

fn encode_value_raw(value: &Value) -> Result<Vec<u8>, WireError> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf).map_err(|e| WireError::Encode(e.to_string()))?;
    Ok(buf)
}

/// Compare two encoded CBOR keys in RFC 8949 §4.2.1 canonical order
/// (shorter encoded byte sequence first, then lexicographical byte order).
fn cmp_cbor_key_bytes(a: &[u8], b: &[u8]) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn canonicalize_value(value: Value) -> Result<Value, WireError> {
    match value {
        Value::Float(f) => {
            if !f.is_finite() {
                return Err(WireError::NonFiniteFloat);
            }
            Ok(Value::Float(f))
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(canonicalize_value(item)?);
            }
            Ok(Value::Array(out))
        }
        Value::Tag(tag, inner) => Ok(Value::Tag(tag, Box::new(canonicalize_value(*inner)?))),
        Value::Map(entries) => {
            let mut keyed = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let ck = canonicalize_value(k)?;
                let cv = canonicalize_value(v)?;
                let key_bytes = encode_value_raw(&ck)?;
                keyed.push((key_bytes, ck, cv));
            }
            keyed.sort_by(|a, b| cmp_cbor_key_bytes(&a.0, &b.0));
            for pair in keyed.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return Err(WireError::DuplicateMapKey);
                }
            }
            let sorted = keyed.into_iter().map(|(_, k, v)| (k, v)).collect();
            Ok(Value::Map(sorted))
        }
        primitive => Ok(primitive),
    }
}

/// Encode `value` into deterministic canonical DAG-CBOR bytes.
pub fn to_dag_cbor<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, WireError> {
    let raw_val =
        Value::serialized(value).map_err(|e| WireError::ValueConversion(e.to_string()))?;
    let canonical = canonicalize_value(raw_val)?;
    encode_value_raw(&canonical)
}

/// Decode a value from canonical DAG-CBOR bytes, rejecting trailing bytes.
pub fn from_dag_cbor<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, WireError> {
    let mut cursor = Cursor::new(bytes);
    let value: T =
        ciborium::from_reader(&mut cursor).map_err(|e| WireError::Decode(e.to_string()))?;
    let consumed = cursor.position() as usize;
    if consumed != bytes.len() {
        return Err(WireError::TrailingBytes(bytes.len() - consumed));
    }
    Ok(value)
}

/// Compact CBOR byte-string serde module for fixed-size `[u8; 32]` arrays
/// (encodes as CBOR major type 2 byte string instead of a 32-element integer array).
pub mod cbor_bytes32 {
    use serde::{Deserializer, Serializer, de};

    pub fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Visitor32;

        impl<'de> de::Visitor<'de> for Visitor32 {
            type Value = [u8; 32];

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a 32-byte sequence")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                v.try_into()
                    .map_err(|_| E::invalid_length(v.len(), &"exactly 32 bytes"))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = [0u8; 32];
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(i, &"32 bytes"))?;
                }
                if seq.next_element::<u8>()?.is_some() {
                    return Err(de::Error::invalid_length(33, &"exactly 32 bytes"));
                }
                Ok(out)
            }
        }

        deserializer.deserialize_bytes(Visitor32)
    }
}

/// Compact CBOR byte-string serde module for fixed-size `[u8; 64]` Ed25519 signatures.
pub mod cbor_bytes64 {
    use serde::{Deserializer, Serializer, de};

    pub fn serialize<S>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Visitor64;

        impl<'de> de::Visitor<'de> for Visitor64 {
            type Value = [u8; 64];

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a 64-byte sequence")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                v.try_into()
                    .map_err(|_| E::invalid_length(v.len(), &"exactly 64 bytes"))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = [0u8; 64];
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(i, &"64 bytes"))?;
                }
                if seq.next_element::<u8>()?.is_some() {
                    return Err(de::Error::invalid_length(65, &"exactly 64 bytes"));
                }
                Ok(out)
            }
        }

        deserializer.deserialize_bytes(Visitor64)
    }
}

/// Compact CBOR byte-string serde module for variable-length `Vec<u8>` payloads
/// (encodes as CBOR major type 2 byte string instead of a CBOR array of integers).
pub mod cbor_bytes_vec {
    use serde::{Deserializer, Serializer, de};

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct VisitorVec;

        impl<'de> de::Visitor<'de> for VisitorVec {
            type Value = Vec<u8>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a byte string or byte sequence")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(v.to_vec())
            }

            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                Ok(v)
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(4096));
                while let Some(b) = seq.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_bytes(VisitorVec)
    }
}
