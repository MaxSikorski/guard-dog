use gd_core::Untrusted;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use std::{cell::Cell, fmt};

/// Maximum number of nested objects and arrays in a reply.
pub const MAX_JSON_DEPTH: usize = 32;

/// The reason a reply could not be decoded as strict JSON.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JsonError {
    /// Invalid JSON or a document outside the byte budget.
    NotJson,
    /// An object repeated a key.
    DuplicateKey,
    /// Too many nested arrays or objects.
    TooDeep,
    /// A complete value was followed by more than whitespace.
    TrailingData,
}

/// Decodes a bounded JSON document, rejecting duplicates and excessive depth.
///
/// All values are still outside data. A caller passing a field to a catalog
/// pattern must wrap the field in [`Untrusted`].
pub fn parse_bounded(body: &Untrusted<String>) -> Result<Value, JsonError> {
    if body.byte_len() > crate::http::Limits::LAB.max_body_bytes {
        return Err(JsonError::NotJson);
    }
    // expose_untrusted: parse the response body as data within byte and depth limits.
    let mut decoder = serde_json::Deserializer::from_str(body.expose_untrusted());
    let reason = Cell::new(JsonError::NotJson);
    let parsed = Strict {
        depth: 0,
        reason: &reason,
    }
    .deserialize(&mut decoder)
    .map_err(|_| reason.get())?;
    decoder.end().map_err(|_| JsonError::TrailingData)?;
    Ok(parsed)
}

/// Reads a string leaf through dot-separated object keys.
pub fn field_str<'a>(value: &'a Value, dotted: &str) -> Option<&'a str> {
    let mut leaf = value;
    for key in dotted.split('.') {
        if key.is_empty() {
            return None;
        }
        leaf = leaf.as_object()?.get(key)?;
    }
    leaf.as_str()
}

#[derive(Clone, Copy)]
struct Strict<'a> {
    depth: usize,
    reason: &'a Cell<JsonError>,
}

impl Strict<'_> {
    fn fail<E: de::Error>(self, reason: JsonError) -> E {
        self.reason.set(reason);
        E::custom("strict JSON limit")
    }

    fn nested<E: de::Error>(self) -> Result<Self, E> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(self.fail(JsonError::TooDeep));
        }
        Ok(Self {
            depth: self.depth + 1,
            ..self
        })
    }
}

impl<'de> DeserializeSeed<'de> for Strict<'_> {
    type Value = Value;

    fn deserialize<D: de::Deserializer<'de>>(self, decoder: D) -> Result<Value, D::Error> {
        decoder.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Strict<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a bounded JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("invalid JSON number"))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let nested = self.nested()?;
        let mut values = Vec::new();
        while let Some(value) = seq.next_element_seed(nested)? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let nested = self.nested()?;
        let mut values = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if values.contains_key(&key) {
                return Err(self.fail(JsonError::DuplicateKey));
            }
            values.insert(key, map.next_value_seed(nested)?);
        }
        Ok(Value::Object(values))
    }
}
