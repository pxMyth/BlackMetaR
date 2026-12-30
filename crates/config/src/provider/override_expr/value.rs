use std::cmp::Ordering;

use concord_common::budget::ByteBudget;
use serde_json::Value;

use crate::Map;
use crate::error::{ConfigError, Result};

use super::{BinOp, Comparison, Step, Str, Stream};

pub(super) fn binary_value(
    op: BinOp,
    left: &Value,
    right: &Value,
    work: &mut ByteBudget,
) -> Result<Value> {
    charge(work, 1)?;
    match op {
        BinOp::Comparison(comparison) => Ok(Value::Bool(compare_values(comparison, left, right)?)),
        BinOp::Add => add_values(left, right, work),
        BinOp::Sub => sub_values(left, right, work),
        BinOp::Mul => mul_values(left, right, work),
        BinOp::Div => div_values(left, right, work),
        BinOp::Mod => mod_values(left, right),
        BinOp::And | BinOp::Or | BinOp::Alternative => Err(ConfigError::new(
            "stream operator cannot be used as a value",
        )),
    }
}

fn add_values(left: &Value, right: &Value, work: &mut ByteBudget) -> Result<Value> {
    match left {
        Value::Null => Ok(right.clone()),
        Value::String(text) => {
            if right.is_null() {
                return Ok(Value::String(text.clone()));
            }
            let suffix = scalar_text(right)
                .ok_or_else(|| ConfigError::new("cannot add a collection to a string"))?;
            charge(work, text.len().saturating_add(suffix.len()))?;
            Ok(Value::String(format!("{text}{suffix}")))
        }
        Value::Array(array) => {
            charge(work, array.len())?;
            let mut result = array.clone();
            if right.is_null() {
                return Ok(Value::Array(result));
            }
            if let Value::Array(values) = right {
                charge(work, values.len())?;
                result.extend(values.clone());
            } else {
                result.push(right.clone());
            }
            charge(work, result.len())?;
            Ok(Value::Array(result))
        }
        Value::Object(map) => {
            let Value::Object(right_map) = right else {
                return Err(ConfigError::new("cannot add a mapping and a scalar"));
            };
            charge(work, map.len())?;
            let mut result = map.clone();
            for (key, value) in right_map {
                charge(work, key.len())?;
                result.insert(key.clone(), value.clone());
            }
            Ok(Value::Object(result))
        }
        _ if right.is_string() => {
            let prefix = scalar_text(left).unwrap_or_default();
            let suffix = scalar_text(right).unwrap_or_default();
            charge(work, prefix.len().saturating_add(suffix.len()))?;
            Ok(Value::String(format!("{prefix}{suffix}")))
        }
        _ => numeric_binary("+", left, right, work),
    }
}

fn sub_values(left: &Value, right: &Value, work: &mut ByteBudget) -> Result<Value> {
    if left.is_null() {
        return Ok(right.clone());
    }
    if let Value::Array(array) = left {
        let Value::Array(remove) = right else {
            return Err(ConfigError::new(
                "operator - cannot subtract from a collection",
            ));
        };
        charge(work, array.len())?;
        let result: Vec<Value> = array
            .iter()
            .filter(|item| !remove.iter().any(|candidate| candidate == *item))
            .cloned()
            .collect();
        return Ok(Value::Array(result));
    }
    numeric_binary("-", left, right, work)
}

fn mul_values(left: &Value, right: &Value, work: &mut ByteBudget) -> Result<Value> {
    if right.is_null() {
        return Ok(left.clone());
    }
    if left.is_null() && (right.is_array() || right.is_object()) {
        let _ = measure(right, 0, work)?;
        return Ok(right.clone());
    }
    if let Value::Object(map) = left {
        let Value::Object(right_map) = right else {
            return Err(ConfigError::new("cannot multiply mapping and scalar"));
        };
        return deep_merge(map, right_map, work);
    }
    if left.is_array() && right.is_array() {
        let _ = measure(right, 0, work)?;
        return Ok(right.clone());
    }
    if let Value::String(text) = left {
        return repeat_text(text, right, work);
    }
    if let Value::String(text) = right {
        return repeat_text(text, left, work);
    }
    numeric_binary("*", left, right, work)
}

fn repeat_text(text: &str, count: &Value, work: &mut ByteBudget) -> Result<Value> {
    let (count, integer, _) = number_parts(count)
        .ok_or_else(|| ConfigError::new("string multiplier must be a non-negative integer"))?;
    if !integer || count < 0.0 || count > 10_000_000.0 {
        return Err(ConfigError::new(
            "string multiplier cannot exceed 10 million",
        ));
    }
    let count = count as usize;
    let size = text.len().saturating_mul(count);
    charge(work, size)?;
    Ok(Value::String(text.repeat(count)))
}

fn div_values(left: &Value, right: &Value, work: &mut ByteBudget) -> Result<Value> {
    if let Value::String(text) = left {
        let Some(separator) = right.as_str() else {
            return Err(ConfigError::new("operator / requires a string divisor"));
        };
        let parts = split_text(text, separator);
        charge(work, parts.len())?;
        return Ok(Value::Array(parts));
    }
    numeric_binary("/", left, right, work)
}

fn mod_values(left: &Value, right: &Value) -> Result<Value> {
    let (left_number, left_integer, _) =
        number_parts(left).ok_or_else(|| ConfigError::new("modulo requires numeric values"))?;
    let (right_number, right_integer, _) =
        number_parts(right).ok_or_else(|| ConfigError::new("modulo requires numeric values"))?;
    if left_integer && right_integer {
        if right_number == 0.0 {
            return Err(ConfigError::new("cannot modulo by zero"));
        }
        return Ok(Value::from(left_number as i64 % right_number as i64));
    }
    let value = left_number % right_number;
    serde_json::Number::from_f64(value)
        .map(Value::Number)
        .ok_or_else(|| ConfigError::new("invalid modulo result"))
}

fn numeric_binary(op: &str, left: &Value, right: &Value, work: &mut ByteBudget) -> Result<Value> {
    let (left_number, left_integer, _) = number_parts(left)
        .ok_or_else(|| ConfigError::new(format!("operator {op} cannot be used here")))?;
    let (right_number, right_integer, _) = number_parts(right)
        .ok_or_else(|| ConfigError::new(format!("operator {op} cannot be used here")))?;
    charge(work, 1)?;
    let value = match op {
        "+" if left_integer && right_integer => {
            Value::from((left_number as i64).wrapping_add(right_number as i64))
        }
        "-" if left_integer && right_integer => {
            Value::from((left_number as i64).wrapping_sub(right_number as i64))
        }
        "*" if left_integer && right_integer => {
            Value::from((left_number as i64).wrapping_mul(right_number as i64))
        }
        "/" => return number_value(left_number / right_number),
        _ => {
            let value = match op {
                "+" => left_number + right_number,
                "-" => left_number - right_number,
                "*" => left_number * right_number,
                _ => return Err(ConfigError::new(format!("unsupported operator {op}"))),
            };
            return number_value(value);
        }
    };
    Ok(value)
}

fn number_value(value: f64) -> Result<Value> {
    serde_json::Number::from_f64(value)
        .map(Value::Number)
        .ok_or_else(|| ConfigError::new("operator produced a non-finite number"))
}

fn compare_values(op: Comparison, left: &Value, right: &Value) -> Result<bool> {
    match op {
        Comparison::Equal | Comparison::NotEqual => {
            let equal = if left.is_null() && right.is_null() {
                true
            } else if let (Some(l), Some(r)) = (number_parts(left), number_parts(right)) {
                l.2 && r.2 && l.1 == r.1 && l.0 == r.0
            } else if let (Some(l), Some(r)) = (scalar_text(left), scalar_text(right)) {
                l == r
            } else {
                false
            };
            Ok(equal == matches!(op, Comparison::Equal))
        }
        Comparison::Less
        | Comparison::LessEqual
        | Comparison::Greater
        | Comparison::GreaterEqual => {
            if left.is_null() || right.is_null() {
                let both = left.is_null() && right.is_null();
                return Ok(both && matches!(op, Comparison::LessEqual | Comparison::GreaterEqual));
            }
            if let (Some(l), Some(r)) = (number_parts(left), number_parts(right)) {
                return Ok(ordered(l.0, r.0, op));
            }
            if let (Value::String(l), Value::String(r)) = (left, right) {
                return Ok(ordered(l, r, op));
            }
            Err(ConfigError::new("cannot order these expression values"))
        }
    }
}

fn ordered<T: PartialOrd>(left: T, right: T, op: Comparison) -> bool {
    match op {
        Comparison::Less => left < right,
        Comparison::LessEqual => left <= right,
        Comparison::Greater => left > right,
        Comparison::GreaterEqual => left >= right,
        Comparison::Equal | Comparison::NotEqual => false,
    }
}

pub(super) fn compare_sort(left: &Value, right: &Value) -> Result<Ordering> {
    let rank = |value: &Value| match value {
        Value::Null => 0,
        Value::Bool(_) => 1,
        Value::Number(_) => 2,
        Value::String(_) => 3,
        _ => 4,
    };
    let left_rank = rank(left);
    let right_rank = rank(right);
    if left_rank != right_rank {
        return Ok(left_rank.cmp(&right_rank));
    }
    match (left, right) {
        (Value::Null, Value::Null) => Ok(Ordering::Equal),
        (Value::Bool(l), Value::Bool(r)) => Ok(l.cmp(r)),
        (Value::Number(l), Value::Number(r)) => Ok(l
            .as_f64()
            .partial_cmp(&r.as_f64())
            .unwrap_or(Ordering::Equal)),
        (Value::String(l), Value::String(r)) => Ok(l.cmp(r)),
        _ => Err(ConfigError::new("sort only supports scalar array values")),
    }
}

pub(super) fn flatten_into(
    values: &[Value],
    depth: Option<usize>,
    result: &mut Vec<Value>,
    work: &mut ByteBudget,
) -> Result<()> {
    charge(work, values.len())?;
    for value in values {
        let Some(next_depth) = depth else {
            if let Value::Array(array) = value {
                flatten_into(array, None, result, work)?;
            } else {
                result.push(value.clone());
            }
            continue;
        };
        if next_depth == 0 {
            result.push(value.clone());
            continue;
        }
        if let Value::Array(array) = value {
            flatten_into(array, Some(next_depth - 1), result, work)?;
        } else {
            result.push(value.clone());
        }
    }
    Ok(())
}

pub(super) fn deep_merge(left: &Map, right: &Map, work: &mut ByteBudget) -> Result<Value> {
    let mut result = left.clone();
    for (key, value) in right {
        charge(work, key.len())?;
        if let (Some(Value::Object(left_map)), Value::Object(right_map)) = (result.get(key), value)
        {
            result.insert(key.clone(), deep_merge(left_map, right_map, work)?);
        } else {
            result.insert(key.clone(), value.clone());
        }
    }
    Ok(Value::Object(result))
}

pub(super) fn yaml_string(value: &Value, work: &mut ByteBudget) -> Result<Str> {
    charge(work, 1)?;
    match value {
        Value::Null => Ok("null".to_owned()),
        Value::Bool(true) => Ok("true".to_owned()),
        Value::Bool(false) => Ok("false".to_owned()),
        Value::String(text) if yaml_plain(text) => {
            charge(work, text.len())?;
            Ok(text.clone())
        }
        Value::String(text) => {
            let escaped = text
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
                .replace('\t', "\\t");
            charge(work, escaped.len() + 2)?;
            Ok(format!("\"{escaped}\""))
        }
        Value::Number(number) => Ok(number.to_string()),
        Value::Array(array) => {
            let mut result = String::new();
            for item in array {
                result.push_str("- ");
                result.push_str(&yaml_string(item, work)?);
                result.push('\n');
            }
            Ok(result)
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut result = String::new();
            for key in keys {
                let key_text = yaml_string(&Value::String((*key).clone()), work)?;
                result.push_str(&key_text);
                result.push_str(": ");
                result.push_str(&yaml_string(map.get(key).unwrap_or(&Value::Null), work)?);
                result.push('\n');
            }
            Ok(result)
        }
    }
}

fn yaml_plain(text: &str) -> bool {
    if text.is_empty() {
        return true;
    }
    let blocked = [
        "null", "Null", "NULL", "~", "true", "True", "TRUE", "false", "False", "FALSE", "yes",
        "Yes", "YES", "no", "No", "NO", "on", "On", "ON", "off", "Off", "OFF",
    ];
    if blocked.contains(&text) {
        return false;
    }
    if text.parse::<f64>().is_ok() {
        return false;
    }
    let first = text.chars().next().unwrap_or_default();
    if first.is_ascii_digit()
        || matches!(
            first,
            '-' | '?'
                | ':'
                | ','
                | '['
                | ']'
                | '{'
                | '}'
                | '#'
                | '&'
                | '*'
                | '!'
                | '|'
                | '>'
                | '\''
                | '"'
                | '%'
                | '@'
                | '`'
        )
    {
        return false;
    }
    !text.contains([':', '#', '\n', '\t', '\r'])
        && !text.starts_with(' ')
        && !text.ends_with(' ')
        && !text.contains(" - ")
}

pub(super) fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Bool(true) => Some("true".to_owned()),
        Value::Bool(false) => Some("false".to_owned()),
        Value::Number(number) => Some(number.to_string()),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}

pub(super) fn number_parts(value: &Value) -> Option<(f64, bool, bool)> {
    match value {
        Value::Number(number) => Some((number.as_f64()?, !number.is_f64(), true)),
        _ => None,
    }
}

pub(super) fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "!!null",
        Value::Bool(_) => "!!bool",
        Value::String(_) => "!!str",
        Value::Array(_) => "!!seq",
        Value::Object(_) => "!!map",
        Value::Number(number) if number.is_f64() => "!!float",
        Value::Number(_) => "!!int",
    }
}

pub(super) fn string_value(value: &Value, work: &mut ByteBudget) -> Result<Str> {
    match value {
        Value::Null => Ok("null".to_owned()),
        Value::String(text) => Ok(text.clone()),
        Value::Bool(true) => Ok("true".to_owned()),
        Value::Bool(false) => Ok("false".to_owned()),
        Value::Number(number) => Ok(number.to_string()),
        other => yaml_string(other, work).map(|text| text.trim_end_matches('\n').to_owned()),
    }
}

pub(super) fn lookup_path(input: &Value, path: &[Step], work: &mut ByteBudget) -> Result<Stream> {
    if path.is_empty() {
        return Ok(vec![input.clone()]);
    }
    let Some((step, tail)) = path.split_first() else {
        return Ok(vec![input.clone()]);
    };
    let mut results = Vec::new();
    match step {
        Step::Field(key) => {
            if !input.is_object() {
                return Ok(vec![Value::Null]);
            }
            charge(work, key.len())?;
            let child = input.get(key).cloned().unwrap_or(Value::Null);
            results.extend(lookup_path(&child, tail, work)?);
        }
        Step::Index(index) => {
            let Some(array) = input.as_array() else {
                return Ok(vec![Value::Null]);
            };
            let Some(index) = array_index(*index, array.len()) else {
                return Ok(vec![Value::Null]);
            };
            let child = array.get(index).cloned().unwrap_or(Value::Null);
            results.extend(lookup_path(&child, tail, work)?);
        }
        Step::Each => match input {
            Value::Array(array) => {
                for child in array {
                    results.extend(lookup_path(child, tail, work)?);
                }
            }
            Value::Object(map) => {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                for key in keys {
                    let child = map.get(key).cloned().unwrap_or(Value::Null);
                    results.extend(lookup_path(&child, tail, work)?);
                }
            }
            _ => {}
        },
    }
    Ok(results)
}

pub(super) fn single(values: Stream) -> Result<Option<Value>> {
    match values.len() {
        0 => Ok(None),
        1 => Ok(values.into_iter().next()),
        count => Err(ConfigError::new(format!(
            "expression produced {count} results; collect them with [...]"
        ))),
    }
}

pub(super) fn truthy(value: &Value) -> bool {
    !matches!(value, Value::Null | Value::Bool(false))
}

pub(super) fn array_index(index: i64, len: usize) -> Option<usize> {
    if index < 0 {
        len.checked_sub(usize::try_from(index.unsigned_abs()).ok()?)
    } else {
        usize::try_from(index).ok()
    }
}

pub(super) fn split_text(text: &str, separator: &str) -> Vec<Value> {
    if text.is_empty() {
        return Vec::new();
    }
    if separator.is_empty() {
        return text
            .chars()
            .map(|ch| Value::String(ch.to_string()))
            .collect();
    }
    text.split(separator)
        .map(|part| Value::String(part.to_owned()))
        .collect()
}

pub(super) fn go_replace_all(
    regex: &regex::Regex,
    text: &str,
    replacement: &str,
    work: &mut ByteBudget,
) -> Result<Str> {
    let mut result = String::new();
    let mut last = 0usize;
    for capture in regex.captures_iter(text) {
        let Some(matched) = capture.get(0) else {
            continue;
        };
        let gap = text.get(last..matched.start()).unwrap_or_default();
        charge(work, gap.len())?;
        result.push_str(gap);
        let mut index = 0usize;
        let bytes = replacement.as_bytes();
        while index < bytes.len() {
            if bytes[index] == b'$' && index + 1 < bytes.len() {
                if bytes[index + 1] == b'$' {
                    result.push('$');
                    index += 2;
                    continue;
                }
                if let Some((expanded, used)) =
                    expand_group(&capture, replacement.get(index + 1..).unwrap_or_default())
                {
                    charge(work, expanded.len())?;
                    result.push_str(expanded);
                    index += 1 + used;
                    continue;
                }
            }
            let Some(ch) = replacement.get(index..).and_then(|s| s.chars().next()) else {
                break;
            };
            charge(work, ch.len_utf8())?;
            result.push(ch);
            index += ch.len_utf8();
        }
        last = matched.end();
    }
    let tail = text.get(last..).unwrap_or_default();
    charge(work, tail.len())?;
    result.push_str(tail);
    Ok(result)
}

fn expand_group<'a>(capture: &'a regex::Captures<'_>, tail: &str) -> Option<(&'a str, usize)> {
    if tail.as_bytes().first() == Some(&b'{') {
        let end = tail.find('}')?;
        let name = tail.get(1..end)?;
        let (number, _) = parse_group(name)?;
        let value = if number == 0 {
            capture.get(0)
        } else {
            capture.get(number)
        }?;
        return Some((value.as_str(), end + 1));
    }
    let (number, used) = parse_group(tail)?;
    let value = if number == 0 {
        capture.get(0)
    } else {
        capture.get(number)
    }?;
    Some((value.as_str(), used))
}

fn parse_group(text: &str) -> Option<(usize, usize)> {
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return None;
    }
    let number = text.get(..digits)?.parse().ok()?;
    Some((number, digits))
}

pub(super) fn charge(budget: &mut ByteBudget, bytes: usize) -> Result<()> {
    budget.charge_usize(bytes).map_err(ConfigError::from_source)
}

pub(super) fn depth_limit() -> usize {
    granit_parser::Options::default().block_nesting_limit
}

pub(super) fn measure(value: &Value, depth: usize, work: &mut ByteBudget) -> Result<usize> {
    if depth > depth_limit() {
        return Err(ConfigError::new(
            "override value exceeds the configuration nesting limit",
        ));
    }
    let mut size: usize = 1;
    charge(work, 1)?;
    let slot = std::mem::size_of::<Value>();
    match value {
        Value::Object(map) => {
            let slots = map
                .len()
                .saturating_mul(slot + std::mem::size_of::<String>());
            charge(work, slots)?;
            size = size.saturating_add(slots);
            for (key, value) in map {
                charge(work, key.len())?;
                size =
                    size.saturating_add(key.len())
                        .saturating_add(measure(value, depth + 1, work)?);
            }
        }
        Value::Array(values) => {
            let slots = values.len().saturating_mul(slot);
            charge(work, slots)?;
            size = size.saturating_add(slots);
            for value in values {
                size = size.saturating_add(measure(value, depth + 1, work)?);
            }
        }
        Value::String(text) => {
            charge(work, text.len())?;
            size = size.saturating_add(text.len());
        }
        _ => {}
    }
    Ok(size)
}
