use std::{cmp::Ordering, collections::HashSet};

use concord_common::budget::ByteBudget;
use serde_json::Value;

use crate::Map;
use crate::error::{ConfigError, Result};

use super::Str;
use super::value::{binary_value, truthy};
use super::value::{
    charge, lookup_path, number_parts, scalar_text, single, string_value, type_name,
};
use super::value::{compare_sort, flatten_into, go_replace_all, split_text, yaml_string};
use super::{BinOp, Expr, Stream, StringPart, update_at};

pub(super) fn eval_stream(expr: &Expr, input: &Value, work: &mut ByteBudget) -> Result<Stream> {
    let _ = super::value::measure(input, 0, work)?;
    match expr {
        Expr::Literal(value) => {
            let _ = super::value::measure(value, 0, work)?;
            Ok(vec![value.clone()])
        }
        Expr::Read(path) => lookup_path(input, path, work),
        Expr::Pipe(stages) => {
            let mut values = vec![input.clone()];
            for stage in stages {
                values = eval_inputs(stage, &values, work)?;
            }
            Ok(values)
        }
        Expr::Union(exprs) => {
            let mut values = Vec::new();
            for expr in exprs {
                values.extend(eval_stream(expr, input, work)?);
            }
            Ok(values)
        }
        Expr::Array(exprs) => {
            let mut values = Vec::new();
            for expr in exprs {
                values.extend(eval_stream(expr, input, work)?);
            }
            Ok(vec![Value::Array(values)])
        }
        Expr::Mapping(entries) => {
            let mut map = Map::new();
            for entry in entries {
                let values = eval_stream(&entry.value, input, work)?;
                if let Some(value) = values.into_iter().last() {
                    map.insert(entry.key.clone(), value);
                }
            }
            Ok(vec![Value::Object(map)])
        }
        Expr::String(parts) => Ok(vec![eval_string(parts, input, work)?]),
        Expr::Function(name, args) => {
            let args = eval_args(args, input, work)?;
            Ok(eval_function(name, args, input, work)?)
        }
        Expr::StreamFn(name, args) => eval_stream_function(name, args, input, work),
        Expr::Binary(left, op, right) => eval_binary(left, *op, right, input, work),
        Expr::Update { path, op, rhs } => {
            let mut growth = ByteBudget::new(work.remaining());
            let value = update_at(input.clone(), path, *op, rhs, input, &mut growth, work)?;
            charge(work, usize::try_from(growth.used()).unwrap_or(usize::MAX))?;
            Ok(vec![value])
        }
    }
}

fn eval_inputs(expr: &Expr, inputs: &[Value], work: &mut ByteBudget) -> Result<Stream> {
    if let Expr::Pipe(stages) = expr
        && let Some((first, rest)) = stages.split_first()
    {
        let mut values = eval_inputs(first, inputs, work)?;
        for stage in rest {
            values = eval_inputs(stage, &values, work)?;
        }
        return Ok(values);
    }
    let mut values = Vec::new();
    if let Expr::Union(branches) = expr {
        for branch in branches {
            values.extend(eval_inputs(branch, inputs, work)?);
        }
    } else {
        for input in inputs {
            values.extend(eval_stream(expr, input, work)?);
        }
    }
    Ok(values)
}

fn eval_args(args: &[Expr], input: &Value, work: &mut ByteBudget) -> Result<Vec<Option<Value>>> {
    let mut result = Vec::new();
    for arg in args {
        let stream = eval_stream(arg, input, work)?;
        result.push(single(stream)?);
    }
    Ok(result)
}

fn eval_string(parts: &[StringPart], input: &Value, work: &mut ByteBudget) -> Result<Value> {
    let mut result = String::new();
    for part in parts {
        match part {
            StringPart::Literal(text) => {
                charge(work, text.len())?;
                result.push_str(text);
            }
            StringPart::Expr(expr) => {
                let stream = eval_stream(expr, input, work)?;
                if let Some(value) = stream.into_iter().next() {
                    let text = string_value(&value, work)?;
                    charge(work, text.len())?;
                    result.push_str(&text);
                }
            }
        }
    }
    Ok(Value::String(result))
}

fn eval_stream_function(
    name: &str,
    args: &[Expr],
    input: &Value,
    work: &mut ByteBudget,
) -> Result<Stream> {
    match name {
        "map" => stream_map(args, input, work),
        "filter" => stream_filter(args, input, work),
        "map_values" => stream_map_values(args, input, work),
        "to_entries" => stream_to_entries(input),
        "from_entries" => stream_from_entries(input),
        "with_entries" => stream_with_entries(args, input, work),
        "any_c" | "all_c" => stream_any_all(name, args, input, work),
        _ => Err(ConfigError::new(format!(
            "unsupported stream function {name:?}"
        ))),
    }
}

fn stream_map(args: &[Expr], input: &Value, work: &mut ByteBudget) -> Result<Stream> {
    let values = collection_values(input, work)?;
    let mut result = Vec::new();
    for expr in args {
        for value in &values {
            result.extend(eval_stream(expr, value, work)?);
        }
    }
    Ok(vec![Value::Array(result)])
}

fn stream_filter(args: &[Expr], input: &Value, work: &mut ByteBudget) -> Result<Stream> {
    let values = collection_values(input, work)?;
    let mut result = Vec::new();
    for value in values {
        let matched = args.iter().any(|arg| {
            eval_stream(arg, &value, work)
                .map(|stream| stream.into_iter().any(|value| truthy(&value)))
                .unwrap_or(false)
        });
        if matched {
            result.push(value);
        }
    }
    Ok(vec![Value::Array(result)])
}

fn stream_map_values(args: &[Expr], input: &Value, work: &mut ByteBudget) -> Result<Stream> {
    match input {
        Value::Array(array) => {
            let mut result = array.clone();
            for value in &mut result {
                if let Some(mapped) = eval_first(args, value, work)? {
                    *value = mapped;
                }
            }
            Ok(vec![Value::Array(result)])
        }
        Value::Object(map) => {
            let mut result = map.clone();
            for value in result.values_mut() {
                if let Some(mapped) = eval_first(args, value, work)? {
                    *value = mapped;
                }
            }
            Ok(vec![Value::Object(result)])
        }
        _ => Err(ConfigError::new(
            "map_values only supports arrays and mappings",
        )),
    }
}

fn eval_first(args: &[Expr], input: &Value, work: &mut ByteBudget) -> Result<Option<Value>> {
    for arg in args {
        let stream = eval_stream(arg, input, work)?;
        if let Some(value) = stream.into_iter().next() {
            return Ok(Some(value));
        }
    }
    Ok(None)
}

fn stream_to_entries(input: &Value) -> Result<Stream> {
    match input {
        Value::Null => Ok(Vec::new()),
        Value::Array(array) => Ok(vec![Value::Array(
            array
                .iter()
                .enumerate()
                .map(|(index, value)| {
                    let mut map = Map::new();
                    map.insert("key".to_owned(), Value::from(index));
                    map.insert("value".to_owned(), value.clone());
                    Value::Object(map)
                })
                .collect(),
        )]),
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            Ok(vec![Value::Array(
                keys.into_iter()
                    .map(|key| {
                        let mut entry = Map::new();
                        entry.insert("key".to_owned(), Value::String(key.clone()));
                        entry.insert(
                            "value".to_owned(),
                            map.get(key).cloned().unwrap_or(Value::Null),
                        );
                        Value::Object(entry)
                    })
                    .collect(),
            )])
        }
        _ => Err(ConfigError::new("to_entries requires an array or mapping")),
    }
}

fn stream_from_entries(input: &Value) -> Result<Stream> {
    let Some(entries) = input.as_array() else {
        return Ok(Vec::new());
    };
    let mut map = Map::new();
    for entry in entries {
        let Some(entry) = entry.as_object() else {
            return Err(ConfigError::new("entry must be a mapping"));
        };
        let key = entry
            .get("key")
            .and_then(Value::as_str)
            .ok_or_else(|| ConfigError::new("entry key must be a string"))?;
        let value = entry.get("value").cloned().unwrap_or(Value::Null);
        map.insert(key.to_owned(), value);
    }
    Ok(vec![Value::Object(map)])
}

fn stream_with_entries(args: &[Expr], input: &Value, work: &mut ByteBudget) -> Result<Stream> {
    let Some(map) = input.as_object() else {
        return Err(ConfigError::new("with_entries only supports mappings"));
    };
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    let mut entries = Vec::new();
    for key in keys {
        let mut entry = Map::new();
        entry.insert("key".to_owned(), Value::String(key.clone()));
        entry.insert(
            "value".to_owned(),
            map.get(key).cloned().unwrap_or(Value::Null),
        );
        let input = Value::Object(entry);
        for arg in args {
            entries.extend(eval_stream(arg, &input, work)?);
        }
    }
    stream_from_entries(&Value::Array(entries))
}

fn stream_any_all(
    name: &str,
    args: &[Expr],
    input: &Value,
    work: &mut ByteBudget,
) -> Result<Stream> {
    let Some(values) = input.as_array() else {
        return Err(ConfigError::new("any_c/all_c only supports arrays"));
    };
    let mut result = name == "all_c";
    for value in values {
        let matched = args.iter().any(|arg| {
            eval_stream(arg, value, work)
                .map(|stream| {
                    stream
                        .into_iter()
                        .next()
                        .is_some_and(|value| truthy(&value))
                })
                .unwrap_or(false)
        });
        if name == "any_c" && matched {
            return Ok(vec![Value::Bool(true)]);
        }
        if name == "all_c" && !matched {
            return Ok(vec![Value::Bool(false)]);
        }
        result = matched;
    }
    Ok(vec![Value::Bool(result)])
}

fn collection_values(input: &Value, work: &mut ByteBudget) -> Result<Vec<Value>> {
    match input {
        Value::Array(array) => Ok(array.clone()),
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut values = Vec::with_capacity(keys.len());
            for key in keys {
                charge(work, key.len())?;
                values.push(map.get(key).cloned().unwrap_or(Value::Null));
            }
            Ok(values)
        }
        _ => Err(ConfigError::new("expected array or mapping")),
    }
}

fn eval_function(
    name: &str,
    args: Vec<Option<Value>>,
    input: &Value,
    work: &mut ByteBudget,
) -> Result<Vec<Value>> {
    arity(name, args.len())?;
    let first = args.first().cloned().flatten();
    let second = args.get(1).cloned().flatten();
    let value = match name {
        "select" => {
            return Ok(if first.as_ref().is_some_and(truthy) {
                vec![input.clone()]
            } else {
                Vec::new()
            });
        }
        "not" => Value::Bool(!truthy(input)),
        "reverse" => {
            let mut array = collection_array(input, "reverse")?.clone();
            array.reverse();
            Value::Array(array)
        }
        "sort" => sorted(input)?,
        "unique" => unique(input, work)?,
        "flatten" => flattened(input, first.as_ref(), work)?,
        "any" | "all" => {
            let array = collection_array(input, name)?;
            Value::Bool(if name == "any" {
                array.iter().any(truthy)
            } else {
                array.iter().all(truthy)
            })
        }
        "length" => Value::from(length(input)?),
        "type" => Value::String(type_name(input).to_owned()),
        "keys" => keys(input)?,
        "has" => Value::Bool(has(input, first.as_ref())?),
        "contains" => Value::Bool(contains(input, &first.unwrap_or(Value::Null), work)?),
        "sub" | "test" => return Ok(vec![regex_function(name, input, first, second, work)?]),
        "split" => return Ok(vec![split_function(input, first.as_ref(), work)?]),
        "join" => Value::String(join_function(input, first.as_ref(), work)?),
        "upcase" => Value::String(text_function(input, name, work)?),
        "downcase" => Value::String(text_function(input, name, work)?),
        "trim" => Value::String(text_function(input, name, work)?),
        "tostring" => Value::String(tostring(input, work)?),
        "tonumber" => tonumber(input)?,
        _ => return Err(ConfigError::new(format!("unsupported function {name:?}"))),
    };
    Ok(vec![value])
}

fn arity(name: &str, count: usize) -> Result<()> {
    let allowed: &[usize] = match name {
        "not" | "reverse" | "sort" | "unique" | "any" | "all" | "length" | "type" | "keys"
        | "upcase" | "downcase" | "trim" | "tostring" | "tonumber" => &[0],
        "flatten" => &[0, 1],
        "select" | "has" | "contains" | "split" | "join" => &[1],
        "test" => &[1, 2],
        "sub" => &[2],
        _ => return Ok(()),
    };
    if allowed.contains(&count) {
        Ok(())
    } else {
        Err(ConfigError::new(format!(
            "{name} expects {allowed:?} arguments, got {count}"
        )))
    }
}

fn collection_array<'a>(input: &'a Value, name: &str) -> Result<&'a Vec<Value>> {
    input
        .as_array()
        .ok_or_else(|| ConfigError::new(format!("{name} only supports arrays")))
}

fn sorted(input: &Value) -> Result<Value> {
    let array = collection_array(input, "sort")?;
    let mut result = array.clone();
    let mut error = None;
    result.sort_by(|left, right| match compare_sort(left, right) {
        Ok(order) => order,
        Err(err) => {
            if error.is_none() {
                error = Some(err);
            }
            Ordering::Equal
        }
    });
    if let Some(err) = error {
        return Err(err);
    }
    Ok(Value::Array(result))
}

fn unique(input: &Value, work: &mut ByteBudget) -> Result<Value> {
    let array = collection_array(input, "unique")?;
    let mut seen = HashSet::new();
    let mut result = Vec::new();
    for value in array {
        let key = yaml_string(value, &mut ByteBudget::new(u64::MAX))?;
        charge(work, key.len())?;
        if seen.insert(key) {
            result.push(value.clone());
        }
    }
    Ok(Value::Array(result))
}

fn flattened(input: &Value, depth: Option<&Value>, work: &mut ByteBudget) -> Result<Value> {
    let array = collection_array(input, "flatten")?;
    let depth = match depth {
        None => None,
        Some(value) => {
            let (number, integer, _) = number_parts(value)
                .ok_or_else(|| ConfigError::new("flatten depth must be a non-negative integer"))?;
            if !integer || number < 0.0 {
                return Err(ConfigError::new(
                    "flatten depth must be a non-negative integer",
                ));
            }
            Some(number as usize)
        }
    };
    let mut result = Vec::new();
    flatten_into(array, depth, &mut result, work)?;
    Ok(Value::Array(result))
}

fn length(input: &Value) -> Result<usize> {
    Ok(match input {
        Value::Null => 0,
        Value::String(text) => text.len(),
        Value::Array(array) => array.len(),
        Value::Object(map) => map.len(),
        Value::Bool(value) => value.to_string().len(),
        Value::Number(number) => number.to_string().len(),
    })
}

fn keys(input: &Value) -> Result<Value> {
    match input {
        Value::Object(map) => {
            let mut result: Vec<&String> = map.keys().collect();
            result.sort();
            Ok(Value::Array(
                result
                    .into_iter()
                    .map(|key| Value::String(key.clone()))
                    .collect(),
            ))
        }
        Value::Array(array) => Ok(Value::Array((0..array.len()).map(Value::from).collect())),
        _ => Err(ConfigError::new("keys cannot be used with this value")),
    }
}

fn has(input: &Value, arg: Option<&Value>) -> Result<bool> {
    let Some(arg) = arg else {
        return Ok(false);
    };
    Ok(match input {
        Value::Object(map) => arg.as_str().is_some_and(|key| map.contains_key(key)),
        Value::Array(array) => number_parts(arg).map_or(false, |(number, integer, _)| {
            if !integer {
                return false;
            }
            let index = if number < 0.0 {
                array.len() as i64 + number as i64
            } else {
                number as i64
            };
            index >= 0 && (index as usize) < array.len()
        }),
        _ => false,
    })
}

fn contains(input: &Value, contained: &Value, work: &mut ByteBudget) -> Result<bool> {
    charge(work, 1)?;
    Ok(match input {
        Value::String(text) => contained
            .as_str()
            .is_some_and(|needle| text.contains(needle)),
        Value::Array(array) => match contained {
            Value::Array(values) => {
                for wanted in values {
                    let mut found = false;
                    for candidate in array {
                        if candidate == wanted || contains(candidate, wanted, work)? {
                            found = true;
                            break;
                        }
                    }
                    if !found {
                        return Ok(false);
                    }
                }
                true
            }
            _ => {
                let mut found = false;
                for candidate in array {
                    if candidate == contained || contains(candidate, contained, work)? {
                        found = true;
                        break;
                    }
                }
                found
            }
        },
        Value::Object(map) => match contained {
            Value::Object(wanted) => {
                for (key, value) in wanted {
                    let Some(candidate) = map.get(key) else {
                        return Ok(false);
                    };
                    if candidate != value && !contains(candidate, value, work)? {
                        return Ok(false);
                    }
                }
                true
            }
            _ => false,
        },
        _ => number_parts(input)
            .zip(number_parts(contained))
            .is_some_and(|(left, right)| left.2 && right.2 && left.0 == right.0),
    })
}

fn regex_function(
    name: &str,
    input: &Value,
    pattern: Option<Value>,
    replacement: Option<Value>,
    work: &mut ByteBudget,
) -> Result<Value> {
    let Value::String(text) = input else {
        return Err(ConfigError::new(format!("{name} requires string input")));
    };
    let Some(pattern_text) = pattern.as_ref().and_then(Value::as_str) else {
        return Err(ConfigError::new(format!("{name} pattern must be a string")));
    };
    charge(work, pattern_text.len())?;
    let regex = regex::RegexBuilder::new(pattern_text)
        .size_limit(10 << 20)
        .build()
        .map_err(|err| ConfigError::new(format!("invalid regular expression: {err}")))?;
    charge(work, text.len())?;
    if name == "test" {
        if let Some(options) = replacement.and_then(|v| v.as_str().map(str::to_owned)) {
            if options.trim_matches('g') != "" {
                return Err(ConfigError::new(format!(
                    "unsupported test options {options:?}"
                )));
            }
        }
        return Ok(Value::Bool(regex.is_match(text)));
    }
    let Some(replacement) = replacement.as_ref().and_then(Value::as_str) else {
        return Err(ConfigError::new("sub replacement must be a string"));
    };
    charge(work, replacement.len())?;
    Ok(Value::String(go_replace_all(
        &regex,
        text,
        replacement,
        work,
    )?))
}

fn split_function(
    input: &Value,
    separator: Option<&Value>,
    work: &mut ByteBudget,
) -> Result<Value> {
    if input.is_null() {
        return Ok(Value::Array(Vec::new()));
    }
    let Value::String(text) = input else {
        return Err(ConfigError::new("split requires string input"));
    };
    let separator = separator
        .and_then(Value::as_str)
        .ok_or_else(|| ConfigError::new("split separator must be a string"))?;
    let parts = split_text(text, separator);
    charge(work, parts.len())?;
    Ok(Value::Array(parts))
}

fn join_function(input: &Value, separator: Option<&Value>, work: &mut ByteBudget) -> Result<Str> {
    let Value::Array(values) = input else {
        return Err(ConfigError::new("join requires array input"));
    };
    let separator = separator
        .and_then(Value::as_str)
        .ok_or_else(|| ConfigError::new("join separator must be a string"))?;
    let mut result = String::new();
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            charge(work, separator.len())?;
            result.push_str(separator);
        }
        let part = match value {
            Value::Null | Value::Array(_) | Value::Object(_) => String::new(),
            Value::String(text) => text.clone(),
            other => scalar_text(other).unwrap_or_default(),
        };
        charge(work, part.len())?;
        result.push_str(&part);
    }
    Ok(result)
}

fn text_function(input: &Value, name: &str, work: &mut ByteBudget) -> Result<Str> {
    let Value::String(text) = input else {
        return Err(ConfigError::new(format!("{name} requires string input")));
    };
    let result = match name {
        "upcase" => text.to_uppercase(),
        "downcase" => text.to_lowercase(),
        _ => text.trim().to_owned(),
    };
    charge(work, result.len())?;
    Ok(result)
}

fn tostring(input: &Value, work: &mut ByteBudget) -> Result<Str> {
    match input {
        Value::String(text) => Ok(text.clone()),
        other => yaml_string(other, work),
    }
}

fn tonumber(input: &Value) -> Result<Value> {
    if number_parts(input).is_some() {
        return Ok(input.clone());
    }
    let Some(text) = input.as_str() else {
        return Err(ConfigError::new("tonumber requires string or number input"));
    };
    let (base, digits) =
        if let Some(rest) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            (16, rest)
        } else if let Some(rest) = text.strip_prefix("0o") {
            (8, rest)
        } else {
            (10, text)
        };
    if let Ok(integer) = i64::from_str_radix(digits, base) {
        return Ok(Value::from(integer));
    }
    let float = text
        .parse::<f64>()
        .ok()
        .and_then(serde_json::Number::from_f64)
        .ok_or_else(|| ConfigError::new(format!("cannot convert {text:?} to number")))?;
    Ok(Value::Number(float))
}

fn eval_binary(
    left: &Expr,
    op: BinOp,
    right: &Expr,
    input: &Value,
    work: &mut ByteBudget,
) -> Result<Stream> {
    let left_values = eval_stream(left, input, work)?;
    match op {
        BinOp::Alternative => {
            let mut result = Vec::new();
            for value in left_values {
                if truthy(&value) {
                    result.push(value);
                } else {
                    result.extend(eval_stream(right, input, work)?);
                }
            }
            Ok(result)
        }
        BinOp::And | BinOp::Or => eval_logical(op, left_values, right, input, work),
        _ => {
            let right_values = eval_stream(right, input, work)?;
            let mut result = Vec::new();
            for left_value in &left_values {
                for right_value in &right_values {
                    result.push(binary_value(op, left_value, right_value, work)?);
                }
            }
            Ok(result)
        }
    }
}

fn eval_logical(
    op: BinOp,
    left_values: Stream,
    right: &Expr,
    input: &Value,
    work: &mut ByteBudget,
) -> Result<Stream> {
    let mut result = Vec::new();
    for value in left_values {
        let needs_right =
            (op == BinOp::And && truthy(&value)) || (op == BinOp::Or && !truthy(&value));
        if needs_right {
            let right_values = eval_stream(right, input, work)?;
            if let Some(value) = right_values.into_iter().next() {
                result.push(Value::Bool(truthy(&value)));
            } else {
                result.push(Value::Bool(false));
            }
        } else {
            result.push(Value::Bool(op == BinOp::Or && truthy(&value)));
        }
    }
    Ok(result)
}

pub(super) fn binary(op: BinOp, left: Value, right: Value, work: &mut ByteBudget) -> Result<Value> {
    binary_value(op, &left, &right, work)
}
