use ccos_enterprise_knowledge_model::{canonical_json_v1, LiteralError};
use serde_json::{json, Value};
fn write_normalize(value: &serde_json::Value, output: &mut String) {
    match value {
        serde_json::Value::Null => output.push_str("null"),
        serde_json::Value::Bool(value) => output.push_str(if *value { "true" } else { "false" }),
        serde_json::Value::Number(value) => output.push_str(&value.to_string()),
        serde_json::Value::String(value) => output.push_str(
            &serde_json::to_string(value).expect("serializing a JSON string cannot fail"),
        ),
        serde_json::Value::Array(values) => {
            output.push('[');
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_normalize(value, output);
            }
            output.push(']');
        }
        serde_json::Value::Object(values) => {
            output.push('{');
            let mut keys: Vec<_> = values.keys().collect();
            keys.sort_unstable();
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                output.push_str(
                    &serde_json::to_string(key).expect("serializing a JSON object key cannot fail"),
                );
                output.push(':');
                write_normalize(&values[key], output);
            }
            output.push('}');
        }
    }
}

fn write_extract(value: &serde_json::Value, output: &mut String) {
    match value {
        serde_json::Value::Null => output.push_str("null"),
        serde_json::Value::Bool(value) => output.push_str(if *value { "true" } else { "false" }),
        serde_json::Value::Number(value) => output.push_str(&value.to_string()),
        serde_json::Value::String(value) => output.push_str(
            &serde_json::to_string(value).expect("serializing a JSON string cannot fail"),
        ),
        serde_json::Value::Array(values) => {
            output.push('[');
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_extract(value, output);
            }
            output.push(']');
        }
        serde_json::Value::Object(values) => {
            output.push('{');
            let mut keys: Vec<_> = values.keys().collect();
            keys.sort_unstable();
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                output.push_str(
                    &serde_json::to_string(key).expect("serializing a JSON object key cannot fail"),
                );
                output.push(':');
                write_extract(&values[key], output);
            }
            output.push('}');
        }
    }
}

fn write_semantic(value: &Value, output: &mut String) {
    match value {
        Value::Null => output.push_str("null"),
        Value::Bool(value) => output.push_str(if *value { "true" } else { "false" }),
        Value::Number(value) => output.push_str(&value.to_string()),
        Value::String(value) => output.push_str(
            &serde_json::to_string(value).expect("serializing a JSON string cannot fail"),
        ),
        Value::Array(values) => {
            output.push('[');
            for (index, value) in values.iter().enumerate() {
                if index != 0 {
                    output.push(',');
                }
                write_semantic(value, output);
            }
            output.push(']');
        }
        Value::Object(values) => {
            output.push('{');
            let mut keys: Vec<_> = values.keys().collect();
            keys.sort();
            for (index, key) in keys.into_iter().enumerate() {
                if index != 0 {
                    output.push(',');
                }
                output.push_str(
                    &serde_json::to_string(key).expect("serializing a JSON object key cannot fail"),
                );
                output.push(':');
                write_semantic(&values[key], output);
            }
            output.push('}');
        }
    }
}

fn write_knowledge_model(
    value: &serde_json::Value,
    output: &mut String,
) -> Result<(), LiteralError> {
    match value {
        serde_json::Value::Null => output.push_str("null"),
        serde_json::Value::Bool(value) => output.push_str(if *value { "true" } else { "false" }),
        serde_json::Value::Number(value) => output.push_str(&value.to_string()),
        serde_json::Value::String(value) => output.push_str(
            &serde_json::to_string(value)
                .map_err(|error| LiteralError::InvalidJson(error.to_string()))?,
        ),
        serde_json::Value::Array(values) => {
            output.push('[');
            for (index, value) in values.iter().enumerate() {
                if index != 0 {
                    output.push(',');
                }
                write_knowledge_model(value, output)?;
            }
            output.push(']');
        }
        serde_json::Value::Object(values) => {
            output.push('{');
            let mut keys: Vec<_> = values.keys().collect();
            keys.sort();
            for (index, key) in keys.into_iter().enumerate() {
                if index != 0 {
                    output.push(',');
                }
                output.push_str(
                    &serde_json::to_string(key)
                        .map_err(|error| LiteralError::InvalidJson(error.to_string()))?,
                );
                output.push(':');
                write_knowledge_model(&values[key], output)?;
            }
            output.push('}');
        }
    }
    Ok(())
}

fn next(s: &mut u64) -> u64 {
    *s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
    *s >> 32
}
fn gen(seed: &mut u64, depth: u32) -> Value {
    let r = next(seed);
    match if depth == 0 { r % 5 } else { r % 7 } {
        0 => Value::Null,
        1 => json!(r % 2 == 0),
        2 => json!((r as i32)),
        3 => json!((r as f64) / 17.0),
        4 => json!(format!("éß\n\"{}🙂", r % 100)),
        5 => Value::Array((0..r % 5).map(|_| gen(seed, depth - 1)).collect()),
        _ => {
            let mut map = serde_json::Map::new();
            for i in 0..r % 5 {
                map.insert(format!("{}-{}", next(seed) % 11, i), gen(seed, depth - 1));
            }
            Value::Object(map)
        }
    }
}
#[test]
fn shared_v1_is_byte_identical_to_four_legacy_writers() {
    let mut seed = 47;
    let mut cases: Vec<Value> = (0..10000).map(|_| gen(&mut seed, 4)).collect();
    for snippet in [
        r#"{"⌁":"\u0000\u001f","😀":0.0,"é":[-0.0,1e-300,1e300,18446744073709551615,-9223372036854775808],"a":{"z":false,"a":null}}"#,
        r#"{"a":1,"a":2,"é":"e\u0301","𐀀":"\u2028"}"#,
        r#"[[],{},true,false,null,"\t\r\n\b\f\\\""]"#,
    ] {
        cases.push(serde_json::from_str(snippet).unwrap());
    }
    for (i, v) in cases.iter().enumerate() {
        let [mut a, mut b, mut c, mut d] = std::array::from_fn(|_| String::new());
        write_normalize(v, &mut a);
        write_extract(v, &mut b);
        write_semantic(v, &mut c);
        write_knowledge_model(v, &mut d).unwrap();
        let new = canonical_json_v1(v).unwrap();
        assert_eq!((&new, &new, &new, &new), (&a, &b, &c, &d), "case {i}");
    }
}
