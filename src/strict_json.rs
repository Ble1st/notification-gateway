//! Strenges JSON-Parsen, wie die Python-Dienste es verlangen (`_no_dupes`,
//! `_no_constant`, endliche Zahlen):
//!
//! * doppelte Objektschlüssel sind ein Fehler (Python: `object_pairs_hook`)
//! * `NaN`/`Infinity` sind kein gültiges JSON
//! * Zahlen mit unendlichem Wert werden abgelehnt (`_finite_float`)
//!
//! Wichtig gegenüber signal-cli: die Anfrage wird nach dem Parsen NEU
//! serialisiert und genau dieses eine Objekt weitergeleitet — signal-cli
//! (Jackson) liest sonst mehrere JSON-Werte hintereinander, und doppelte
//! Schlüssel oder Folgedaten könnten am Filter vorbei interpretiert werden.

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use std::fmt;

/// Fehler beim strengen Parsen: menschenlesbarer deutscher Text wie in Python.
#[derive(Debug)]
pub struct JsonError(pub String);

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for JsonError {}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("ein JSON-Wert")
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        if !v.is_finite() {
            return Err(E::custom("Zahl außerhalb des Wertebereichs"));
        }
        Ok(serde_json::Number::from_f64(v)
            .map(Value::Number)
            .unwrap_or(Value::Null))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_string()))
    }
    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(StrictVisitor)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = seq.next_element::<Value>()? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut obj = serde_json::Map::new();
        while let Some((k, v)) = map.next_entry::<String, Value>()? {
            if obj.contains_key(&k) {
                let cut: String = k.chars().take(40).collect();
                return Err(de::Error::custom(format!(
                    "doppelter JSON-Schlüssel: {:?}",
                    cut
                )));
            }
            obj.insert(k, v);
        }
        Ok(Value::Object(obj))
    }
}

/// Streng parsen: `JsonError` mit deutschem Text bei doppelten Schlüsseln,
/// NaN/Infinity (schon vom Lexer abgelehnt) oder unendlichen Floats.
pub fn parse_strict(text: &str) -> Result<Value, JsonError> {
    serde_json::Deserializer::from_str(text)
        .deserialize_any(StrictVisitor)
        .map(|v: Value| v)
        .map_err(|e| JsonError(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doppelte_schluessel() {
        assert!(parse_strict(r#"{"a":1,"a":2}"#).is_err());
        assert!(parse_strict(r#"{"a":1}"#).is_ok());
    }

    #[test]
    fn keine_konstanten() {
        assert!(parse_strict("NaN").is_err());
        assert!(parse_strict("1e999").is_err()); // unendlich
    }

    #[test]
    fn verschachtelt() {
        let v = parse_strict(r#"{"x":[{"y":1}],"z":null}"#).unwrap();
        assert_eq!(v["z"], Value::Null);
    }
}
