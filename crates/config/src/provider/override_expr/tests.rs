use concord_common::budget::ByteBudget;
use serde_json::{Value, json};

use super::OverrideExpressions;
use crate::Map;
use crate::yaml;

fn expressions(list: &[&str]) -> OverrideExpressions {
    let value = Value::Array(
        list.iter()
            .map(|text| Value::String((*text).to_owned()))
            .collect(),
    );
    OverrideExpressions::parse(Some(&value)).expect("parse override expressions")
}

fn run(mapping: Map, list: &[&str]) -> Map {
    let parsed = expressions(list);
    let mut result = mapping;
    let mut growth = ByteBudget::new(u64::MAX);
    let mut work = ByteBudget::new(u64::MAX);
    parsed
        .apply(&mut result, &mut growth, &mut work)
        .expect("apply override expressions");
    result
}

fn run_yaml(text: &str, list: &[&str]) -> String {
    let root = yaml::parse_document(text).expect("parse yaml").root;
    let changed = run(root, list);
    yaml::to_yaml(&Value::Object(changed))
}

fn mapping(value: Value) -> Map {
    value.as_object().cloned().expect("object")
}

#[test]
fn subscription_names_and_protocol_options_are_rewired() {
    let profile = r#"
name: "HK-01"
type: ss
server: hk.example
port: 8388
alpn: [h2, http/1.1]
options:
  tls: {sni: old.example, enabled: false}
  retries: 3
servers:
  - {host: a, password: x}
  - {host: b, password: y}
"#;
    let changed = run_yaml(
        profile,
        &[
            r#".name |= sub("^HK-(.*)$"; "Hong Kong $1")"#,
            r#".name = "[Provider] " + .name"#,
            ".udp = true",
            ".alpn[] |= upcase",
            r#".options *= {"tls": {"enabled": true}, "retries": 2}"#,
            "del(.servers[].password)",
            r#".tag = "[\(.type)] \(.name):\(.port)""#,
        ],
    );
    assert!(
        changed.contains("Hong Kong 01") && changed.contains("Provider"),
        "{changed}"
    );
    assert!(changed.contains("udp: true"), "{changed}");
    assert!(changed.contains("- H2"), "{changed}");
    assert!(changed.contains("- HTTP/1.1"), "{changed}");
    assert!(changed.contains("enabled: true"), "{changed}");
    assert!(changed.contains("retries: 2"), "{changed}");
    assert!(!changed.contains("password"), "{changed}");
    let tagged = run(
        mapping(json!({
            "type": "ss",
            "name": "[Provider] Hong Kong 01",
            "port": 8388
        })),
        &[r#".tag = "[\(.type)] \(.name):\(.port)""#],
    );
    assert_eq!(tagged["tag"], "[ss] [Provider] Hong Kong 01:8388");
}

#[test]
fn sort_unique_and_flatten_build_provider_fields() {
    let changed = run(
        mapping(json!({
            "name": "edge",
            "mixed": [3, null, false, 2, true],
            "duplicates": [1, 1, "1"],
            "nested": [1, [2, [3]]],
            "parts": ["b", "a"],
            "csv": "a,b,c",
            "number": "42"
        })),
        &[
            ".sorted = (.mixed | sort)",
            ".deduplicated = (.duplicates | unique)",
            ".flattened = (.nested | flatten)",
            ".flattened-once = (.nested | flatten(1))",
            r#".joined = (.parts | join("-"))"#,
            r#".csv |= split(",") | .csv |= join("-")"#,
            ".number |= tonumber",
            r#".fallback = false // "default""#,
            ".calculated = (5 + 3) * 2",
        ],
    );
    assert_eq!(changed["sorted"], json!([null, false, true, 2, 3]));
    assert_eq!(changed["deduplicated"], json!([1, "1"]));
    assert_eq!(changed["flattened"], json!([1, 2, 3]));
    assert_eq!(changed["flattened-once"], json!([1, 2, [3]]));
    assert_eq!(changed["joined"], "b-a");
    assert_eq!(changed["csv"], "a-b-c");
    assert_eq!(changed["number"], 42);
    assert_eq!(changed["fallback"], "default");
    assert_eq!(changed["calculated"], 16);
}

#[test]
fn multi_result_pipelines_collect_names_and_filter_servers() {
    let changed = run(
        mapping(json!({
            "items": [
                {"name": "first", "port": 80, "enabled": true},
                {"name": "second", "port": 443, "enabled": false}
            ],
            "scores": {"b": 2, "a": 1}
        })),
        &[
            ".names = [.items[].name]",
            ".enabled-names = [.items[] | select(.enabled) | .name]",
            ".name-ports = [.items[] | (.name, .port)]",
            ".mapped = (.items | map(.name))",
            ".filtered = (.items | filter(.enabled))",
            ".scores = (.scores | map_values(. + 1))",
            ".entries = (.scores | to_entries)",
            ".upper-options = (.scores | with_entries(.key |= upcase))",
            ".has-large-port = ([.items[].port] | any_c(. > 100))",
            ".all-positive = ([.items[].port] | all_c(. > 0))",
        ],
    );
    assert_eq!(changed["names"], json!(["first", "second"]));
    assert_eq!(changed["enabled-names"], json!(["first"]));
    assert_eq!(changed["name-ports"], json!(["first", "second", 80, 443]));
    assert_eq!(changed["mapped"], json!(["first", "second"]));
    assert_eq!(
        changed["filtered"],
        json!([{"name": "first", "port": 80, "enabled": true}])
    );
    assert_eq!(changed["scores"], json!({"a": 2, "b": 3}));
    assert_eq!(
        changed["entries"],
        json!([{"key": "a", "value": 2}, {"key": "b", "value": 3}])
    );
    assert_eq!(changed["upper-options"], json!({"A": 2, "B": 3}));
    assert_eq!(changed["has-large-port"], true);
    assert_eq!(changed["all-positive"], true);
}

#[test]
fn conditional_selection_and_root_filters_follow_the_upstream_shape() {
    let changed = run(
        mapping(json!({"name": "node", "udp": false, "score": 8})),
        &[
            r#". | with_entries(.key |= upcase)"#,
            r#"{"name": .NAME, "udp": .UDP, "type": "ss", "score": .SCORE}"#,
            r#"(select(.score > 5) | .tier) = "fast""#,
            r#"(select(.score < 0) | .ignored) = true"#,
        ],
    );
    assert_eq!(changed["name"], "node");
    assert_eq!(changed["udp"], false);
    assert_eq!(changed["tier"], "fast");
    assert!(!changed.contains_key("ignored"));

    let merged = run(
        mapping(json!({"name": "node", "options": {"tls": {"sni": "x"}}})),
        &[r#". = . * {"root-merged": true, "options": {"tls": {"enabled": true}}}"#],
    );
    assert_eq!(merged["root-merged"], true);
    assert_eq!(merged["options"]["tls"]["sni"], "x");
    assert_eq!(merged["options"]["tls"]["enabled"], true);
}

#[test]
fn multiple_expressions_see_previous_results() {
    let changed = run(
        mapping(json!({
            "name": "edge-01",
            "udp": false,
            "metadata": {"score": 3},
            "items": [{"enabled": true, "label": "a"}, {"enabled": false, "label": "b"}]
        })),
        &[
            ".udp = true",
            r#".name = .name + "-x""#,
            r#"(select(.udp) | .metadata.score) = .metadata.score * 2"#,
            r#"(.items[] | select(.enabled) | .label) |= upcase"#,
            "del(.items[0].missing)",
        ],
    );
    assert_eq!(changed["udp"], true);
    assert_eq!(changed["name"], "edge-01-x");
    assert_eq!(changed["metadata"]["score"], 6);
    assert_eq!(changed["items"][0]["label"], "A");
}

#[test]
fn failed_expression_leaves_no_partial_mapping() {
    let parsed = expressions(&[".name = \"changed\"", ".bad = (.items[])"]);
    let mut source = mapping(json!({"name": "original", "items": [1, 2]}));
    let before = source.clone();
    let mut growth = ByteBudget::new(u64::MAX);
    let mut work = ByteBudget::new(u64::MAX);
    let error = parsed
        .apply(&mut source, &mut growth, &mut work)
        .expect_err("multi result without collection");
    assert!(
        error.to_string().contains("collect them with [...]"),
        "{error}"
    );
    assert_eq!(source, before);
}

#[test]
fn evaluation_stays_within_the_work_budget() {
    let parsed = expressions(&["(.items | map(. + 1) | sort) | .names = [.items[].name]"]);
    let mut source = mapping(json!({
        "items": (0..64).map(|i| json!({"name": format!("n{i}")})).collect::<Vec<_>>()
    }));
    let before = source.clone();
    let mut growth = ByteBudget::new(u64::MAX);
    let mut work = ByteBudget::new(32);
    let error = parsed
        .apply(&mut source, &mut growth, &mut work)
        .expect_err("work budget exceeded");
    assert!(
        error.to_string().contains("length limit exceeded"),
        "{error}"
    );
    assert_eq!(source, before);
}
