//! JSON at the protocol boundary must not silently discard duplicate keys.
use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value};
use std::fmt;

struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UniqueVisitor;
        impl<'de> Visitor<'de> for UniqueVisitor {
            type Value = Unique;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("JSON without duplicate object keys")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Unique, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| Unique(n.into()))
                    .ok_or_else(|| E::custom("non-finite number"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Unique, A::Error> {
                let mut values = Vec::new();
                while let Some(Unique(value)) = seq.next_element()? {
                    values.push(value);
                }
                Ok(Unique(Value::Array(values)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Unique, A::Error> {
                let mut values = Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if values.contains_key(&key) {
                        return Err(de::Error::custom("duplicate object key"));
                    }
                    let Unique(value) = map.next_value()?;
                    values.insert(key, value);
                }
                Ok(Unique(Value::Object(values)))
            }
        }
        deserializer.deserialize_any(UniqueVisitor)
    }
}

pub fn parse(bytes: &[u8]) -> Result<Value, serde_json::Error> {
    serde_json::from_slice::<Unique>(bytes).map(|value| value.0)
}

/// The canonical bytes of a JSON value, used wherever a value is fingerprinted.
///
/// Objects are written with their keys in ascending order of Unicode code
/// points, arrays in their own order, and nothing is written between tokens.
/// Strings use the JSON escapes for `"`, `\`, backspace, form feed, newline,
/// carriage return and tab, `\u00xx` for the remaining control characters, and
/// are otherwise raw UTF-8. Numbers must be integers and are written in
/// decimal; a value with a fraction or exponent has no canonical form here and
/// is refused. The result does not depend on the order in which a value was
/// built or parsed, or on how any Rust type serializes its fields.
pub fn canonical(value: &Value) -> crate::Result<Vec<u8>> {
    fn string(text: &str, out: &mut Vec<u8>) {
        out.push(b'"');
        for c in text.chars() {
            match c {
                '"' => out.extend_from_slice(b"\\\""),
                '\\' => out.extend_from_slice(b"\\\\"),
                '\u{8}' => out.extend_from_slice(b"\\b"),
                '\u{c}' => out.extend_from_slice(b"\\f"),
                '\n' => out.extend_from_slice(b"\\n"),
                '\r' => out.extend_from_slice(b"\\r"),
                '\t' => out.extend_from_slice(b"\\t"),
                c if (c as u32) < 0x20 => {
                    out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes())
                }
                c => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
            }
        }
        out.push(b'"');
    }
    fn write(value: &Value, out: &mut Vec<u8>) -> crate::Result<()> {
        match value {
            Value::Null => out.extend_from_slice(b"null"),
            Value::Bool(true) => out.extend_from_slice(b"true"),
            Value::Bool(false) => out.extend_from_slice(b"false"),
            Value::Number(number) => {
                if !(number.is_u64() || number.is_i64()) {
                    return Err(
                        "a fingerprinted JSON value may contain only integer numbers".into(),
                    );
                }
                out.extend_from_slice(number.to_string().as_bytes());
            }
            Value::String(text) => string(text, out),
            Value::Array(items) => {
                out.push(b'[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(b',');
                    }
                    write(item, out)?;
                }
                out.push(b']');
            }
            Value::Object(fields) => {
                let mut keys: Vec<&String> = fields.keys().collect();
                keys.sort_unstable();
                out.push(b'{');
                for (index, key) in keys.into_iter().enumerate() {
                    if index > 0 {
                        out.push(b',');
                    }
                    string(key, out);
                    out.push(b':');
                    write(&fields[key], out)?;
                }
                out.push(b'}');
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    write(value, &mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn duplicate_fields_nested_arguments_and_excessive_depth_are_rejected() {
        assert!(parse(br#"{"id":1,"id":2}"#).is_err());
        assert!(parse(br#"{"arguments":{"target":"a","target":"b"}}"#).is_err());
        assert!(parse(format!("{}null{}", "[".repeat(150), "]".repeat(150)).as_bytes()).is_err());
        assert!(parse(b"{} {}").is_err());
        let normal = br#"{"values":[1,-1,1.5,true,false,null,"text"]}"#;
        assert_eq!(
            parse(normal).unwrap(),
            serde_json::from_slice::<Value>(normal).unwrap()
        );
    }

    #[test]
    fn canonical_form_is_sorted_compact_and_independent_of_input_order() {
        let text = |value: &Value| String::from_utf8(canonical(value).unwrap()).unwrap();
        // Known answer: nested keys sorted by code point, no whitespace.
        let value = parse(
            br#" { "b" : [ 3, {"z":null,"a":true} ], "a" : -1, "B" : "x", "\u00e9" : false, "aa" : 18446744073709551615 } "#,
        )
        .unwrap();
        assert_eq!(
            text(&value),
            "{\"B\":\"x\",\"a\":-1,\"aa\":18446744073709551615,\"b\":[3,{\"a\":true,\"z\":null}],\"\u{e9}\":false}"
        );
        // The same members in another order and layout give the same bytes.
        let reordered = parse(
            b"{\"\xc3\xa9\":false,\"aa\":18446744073709551615,\"B\":\"x\",\n\"a\":-1,\"b\":[3,{\"a\":true,\"z\":null}]}",
        )
        .unwrap();
        assert_eq!(canonical(&reordered).unwrap(), canonical(&value).unwrap());
        // Array order is significant.
        assert_ne!(
            text(&serde_json::json!([1, 2])),
            text(&serde_json::json!([2, 1]))
        );
        // Strings: fixed escapes, raw UTF-8 otherwise.
        assert_eq!(
            text(&Value::String(
                "q\"b\\n\n\t\r\u{8}\u{c}\u{1}\u{1f}/\u{7f}\u{e9}\u{1f600}".into()
            )),
            "\"q\\\"b\\\\n\\n\\t\\r\\b\\f\\u0001\\u001f/\u{7f}\u{e9}\u{1f600}\""
        );
        // The canonical form parses back to the same value.
        assert_eq!(parse(&canonical(&value).unwrap()).unwrap(), value);
        // Fractions and exponents have no canonical form.
        for refused in ["1.5", "1e3", "[{\"a\":0.0}]"] {
            assert!(
                canonical(&parse(refused.as_bytes()).unwrap()).is_err(),
                "{refused}"
            );
        }
        assert_eq!(text(&serde_json::json!({})), "{}");
        assert_eq!(text(&serde_json::json!([])), "[]");
    }
}
