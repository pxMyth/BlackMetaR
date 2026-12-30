use concord_common::budget::ByteBudget;
use serde_json::Value;

use crate::Map;
use crate::error::{ConfigError, Result};

use self::eval::{binary, eval_stream};
use self::value::{array_index, charge, measure, single, truthy};

mod eval;
mod parse;
#[cfg(test)]
mod tests;
mod value;

type Str = String;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct OverrideExpressions {
    programs: Vec<Vec<Statement>>,
    unsupported: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Statement {
    Assign {
        path: Vec<Step>,
        target: Option<Target>,
        op: UpdateOp,
        rhs: Expr,
    },
    Delete(Vec<Vec<Step>>),
    Filter(Expr),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Target {
    stages: Vec<TargetStage>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TargetStage {
    Test(Expr),
    Path(Vec<Step>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UpdateOp {
    Assign,
    Update,
    Add,
    Sub,
    Mul,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Step {
    Field(String),
    Index(i64),
    Each,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum StringPart {
    Literal(String),
    Expr(Expr),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MapEntry {
    key: String,
    value: Expr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Expr {
    Literal(Value),
    Read(Vec<Step>),
    Pipe(Vec<Expr>),
    Union(Vec<Expr>),
    Array(Vec<Expr>),
    Mapping(Vec<MapEntry>),
    String(Vec<StringPart>),
    Function(String, Vec<Expr>),
    StreamFn(String, Vec<Expr>),
    Binary(Box<Expr>, BinOp, Box<Expr>),
    Update {
        path: Vec<Step>,
        op: UpdateOp,
        rhs: Box<Expr>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BinOp {
    Or,
    And,
    Alternative,
    Comparison(Comparison),
    Add,
    Sub,
    Mul,
    Div,
    Mod,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Comparison {
    Equal,
    NotEqual,
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
}

type Stream = Vec<Value>;

impl OverrideExpressions {
    pub(super) fn parse(value: Option<&Value>) -> Result<Self> {
        let items = match value {
            None | Some(Value::Null) => return Ok(Self::default()),
            Some(Value::Array(items)) => items,
            Some(_) => return Err(ConfigError::new("'override.override-expr' is not a slice")),
        };
        let mut expressions = Self::default();
        for (index, item) in items.iter().enumerate() {
            let prefix = || format!("override.override-expr[{index}]: ");
            let text = item.as_str().ok_or_else(|| {
                ConfigError::new("expected an expression string").prefixed(&prefix())
            })?;
            match parse::program(text).map_err(|err| err.prefixed(&prefix()))? {
                Some(program) => expressions.programs.push(program),
                None => {
                    expressions.unsupported.get_or_insert(index);
                }
            }
        }
        Ok(expressions)
    }

    pub(crate) fn unsupported(&self) -> Option<usize> {
        self.unsupported
    }

    pub(super) fn apply(
        &self,
        mapping: &mut Map,
        growth: &mut ByteBudget,
        work: &mut ByteBudget,
    ) -> Result<()> {
        if let Some(index) = self.unsupported {
            return Err(ConfigError::new(format!(
                "override.override-expr[{index}]: expression is not supported"
            )));
        }
        if self.programs.is_empty() {
            return Ok(());
        }
        for (key, value) in &*mapping {
            charge(work, key.len().saturating_add(std::mem::size_of::<Value>()))?;
            let _ = measure(value, 0, work)?;
        }
        let mut root = Value::Object(mapping.clone());
        let command_result = self
            .programs
            .iter()
            .enumerate()
            .try_for_each(|(index, program)| {
                program.iter().try_for_each(|statement| {
                    statement
                        .apply(&mut root, growth, work)
                        .map_err(|err| err.prefixed(&format!("override.override-expr[{index}]: ")))
                })
            });
        if command_result.is_ok() {
            if let Value::Object(root) = root {
                *mapping = root;
            } else {
                return Err(ConfigError::new(
                    "override.override-expr: root expression must produce a mapping",
                ));
            }
        }
        command_result
    }
}

impl Statement {
    fn apply(
        &self,
        root: &mut Value,
        growth: &mut ByteBudget,
        work: &mut ByteBudget,
    ) -> Result<()> {
        match self {
            Self::Assign {
                path,
                target,
                op,
                rhs,
            } => {
                let context = root.clone();
                match target {
                    Some(target) => apply_target(root, &context, target, *op, rhs, growth, work),
                    None => apply_path(root, &context, path, *op, rhs, growth, work),
                }
            }
            Self::Delete(paths) => {
                let updated = delete_paths(root.clone(), paths, work)?;
                if !updated.is_object() {
                    return Err(ConfigError::new("root expression must produce a mapping"));
                }
                *root = updated;
                Ok(())
            }
            Self::Filter(expr) => {
                let stream = eval_stream(expr, root, work)?;
                let Some(value) = single(stream)? else {
                    return Err(ConfigError::new("filter expression must produce a mapping"));
                };
                if !value.is_object() {
                    return Err(ConfigError::new("filter expression must produce a mapping"));
                }
                *root = value;
                Ok(())
            }
        }
    }
}

fn apply_target(
    root: &mut Value,
    context: &Value,
    target: &Target,
    op: UpdateOp,
    rhs: &Expr,
    growth: &mut ByteBudget,
    work: &mut ByteBudget,
) -> Result<()> {
    let mut selections = vec![TargetSelection {
        value: context.clone(),
        path: Vec::new(),
    }];
    for stage in &target.stages {
        match stage {
            TargetStage::Path(path) => {
                let mut next = Vec::new();
                for selection in selections {
                    expand_target(&selection, path, &mut next, work)?;
                }
                selections = next;
            }
            TargetStage::Test(test) => {
                let mut next = Vec::new();
                for selection in selections {
                    if eval_stream(test, &selection.value, work)?
                        .into_iter()
                        .any(|value| truthy(&value))
                    {
                        next.push(selection);
                    }
                }
                selections = next;
            }
        }
    }
    for selection in selections {
        let updated = update_at(
            root.clone(),
            &selection.path,
            op,
            rhs,
            context,
            growth,
            work,
        )?;
        if !updated.is_object() {
            return Err(ConfigError::new("root expression must produce a mapping"));
        }
        *root = updated;
    }
    Ok(())
}

fn apply_path(
    root: &mut Value,
    context: &Value,
    path: &[Step],
    op: UpdateOp,
    rhs: &Expr,
    growth: &mut ByteBudget,
    work: &mut ByteBudget,
) -> Result<()> {
    let updated = update_at(root.clone(), path, op, rhs, context, growth, work)?;
    if !updated.is_object() {
        return Err(ConfigError::new("root expression must produce a mapping"));
    }
    *root = updated;
    Ok(())
}

fn update_at(
    mut node: Value,
    path: &[Step],
    op: UpdateOp,
    rhs: &Expr,
    context: &Value,
    growth: &mut ByteBudget,
    work: &mut ByteBudget,
) -> Result<Value> {
    let Some((step, tail)) = path.split_first() else {
        return apply_update(node, op, rhs, context, growth, work);
    };
    match step {
        Step::Field(key) => {
            charge(work, key.len())?;
            if node.is_null() {
                node = Value::Object(Map::new());
            }
            let Value::Object(map) = &mut node else {
                return Ok(node);
            };
            let child = map.get(key).cloned().unwrap_or(Value::Null);
            let updated = update_at(child, tail, op, rhs, context, growth, work)?;
            map.insert(key.clone(), updated);
            Ok(node)
        }
        Step::Index(index) => {
            if node.is_null() {
                node = Value::Array(Vec::new());
            }
            let Value::Array(array) = &mut node else {
                return Ok(node);
            };
            let Some(index) = array_index(*index, array.len()) else {
                return Err(ConfigError::new("array index is out of range"));
            };
            if index >= array.len() {
                let added = index - array.len() + 1;
                charge(growth, added.saturating_mul(std::mem::size_of::<Value>()))?;
                array.resize(index, Value::Null);
                array.push(Value::Null);
            }
            let child = array.get(index).cloned().unwrap_or(Value::Null);
            let updated = update_at(child, tail, op, rhs, context, growth, work)?;
            array[index] = updated;
            Ok(node)
        }
        Step::Each => {
            match &mut node {
                Value::Array(array) => {
                    for index in 0..array.len() {
                        let child = array[index].clone();
                        array[index] = update_at(child, tail, op, rhs, context, growth, work)?;
                    }
                }
                Value::Object(map) => {
                    let keys: Vec<String> = map.keys().cloned().collect();
                    for key in keys {
                        let child = map.get(&key).cloned().unwrap_or(Value::Null);
                        let updated = update_at(child, tail, op, rhs, context, growth, work)?;
                        map.insert(key, updated);
                    }
                }
                _ => {}
            }
            Ok(node)
        }
    }
}

fn apply_update(
    old: Value,
    op: UpdateOp,
    rhs: &Expr,
    context: &Value,
    growth: &mut ByteBudget,
    work: &mut ByteBudget,
) -> Result<Value> {
    let value = match op {
        UpdateOp::Assign | UpdateOp::Add | UpdateOp::Sub | UpdateOp::Mul => {
            single(eval_stream(rhs, context, work)?)?
        }
        UpdateOp::Update => single(eval_stream(rhs, &old, work)?)?,
    };
    let Some(value) = value else {
        return Ok(old);
    };
    let result = match op {
        UpdateOp::Assign | UpdateOp::Update => value,
        UpdateOp::Add => binary(BinOp::Add, old, value, work)?,
        UpdateOp::Sub => binary(BinOp::Sub, old, value, work)?,
        UpdateOp::Mul => binary(BinOp::Mul, old, value, work)?,
    };
    let size = measure(&result, 0, work)?;
    charge(growth, size.max(1))?;
    Ok(result)
}

fn delete_paths(root: Value, paths: &[Vec<Step>], work: &mut ByteBudget) -> Result<Value> {
    if paths.is_empty() {
        return Ok(root);
    }
    match root {
        Value::Object(map) => {
            let mut result = Map::new();
            for (key, child) in map {
                let mut tails = Vec::new();
                let mut remove = false;
                for path in paths {
                    let Some((step, tail)) = path.split_first() else {
                        continue;
                    };
                    match step {
                        Step::Field(name) if name != &key => continue,
                        Step::Each | Step::Field(_) => {}
                        _ => continue,
                    }
                    if tail.is_empty() {
                        remove = true;
                        break;
                    }
                    tails.push(tail.to_vec());
                }
                if remove {
                    continue;
                }
                if tails.is_empty() {
                    result.insert(key, child);
                } else {
                    charge(work, key.len())?;
                    result.insert(key, delete_paths(child, &tails, work)?);
                }
            }
            Ok(Value::Object(result))
        }
        Value::Array(array) => {
            let mut remove = vec![false; array.len()];
            let mut tails: Vec<Vec<Vec<Step>>> = vec![Vec::new(); array.len()];
            for path in paths {
                let Some((step, tail)) = path.split_first() else {
                    continue;
                };
                let indexes: Vec<usize> = match step {
                    Step::Each => (0..array.len()).collect(),
                    Step::Index(index) => array_index(*index, array.len())
                        .filter(|index| *index < array.len())
                        .into_iter()
                        .collect(),
                    _ => Vec::new(),
                };
                for index in indexes {
                    if tail.is_empty() {
                        remove[index] = true;
                    } else {
                        tails[index].push(tail.to_vec());
                    }
                }
            }
            let mut result = Vec::with_capacity(array.len());
            for (index, child) in array.into_iter().enumerate() {
                if remove[index] {
                    continue;
                }
                if tails[index].is_empty() {
                    result.push(child);
                } else {
                    result.push(delete_paths(child, &tails[index], work)?);
                }
            }
            Ok(Value::Array(result))
        }
        other => Ok(other),
    }
}

struct TargetSelection {
    value: Value,
    path: Vec<Step>,
}

fn expand_target(
    selection: &TargetSelection,
    path: &[Step],
    out: &mut Vec<TargetSelection>,
    work: &mut ByteBudget,
) -> Result<()> {
    charge(work, 1)?;
    let Some((step, tail)) = path.split_first() else {
        out.push(TargetSelection {
            value: selection.value.clone(),
            path: selection.path.clone(),
        });
        return Ok(());
    };
    match step {
        Step::Field(key) => {
            charge(work, key.len())?;
            let mut next_path = selection.path.clone();
            next_path.push(Step::Field(key.clone()));
            if selection.value.is_null() {
                return expand_target(
                    &TargetSelection {
                        value: Value::Null,
                        path: next_path,
                    },
                    tail,
                    out,
                    work,
                );
            }
            let Some(map) = selection.value.as_object() else {
                return Ok(());
            };
            let child = map.get(key).cloned().unwrap_or(Value::Null);
            expand_target(
                &TargetSelection {
                    value: child,
                    path: next_path,
                },
                tail,
                out,
                work,
            )
        }
        Step::Index(index) => {
            let mut next_path = selection.path.clone();
            next_path.push(Step::Index(*index));
            if selection.value.is_null() {
                return expand_target(
                    &TargetSelection {
                        value: Value::Null,
                        path: next_path,
                    },
                    tail,
                    out,
                    work,
                );
            }
            let Some(array) = selection.value.as_array() else {
                return Ok(());
            };
            let Some(index) = array_index(*index, array.len()) else {
                return Ok(());
            };
            let child = array.get(index).cloned().unwrap_or(Value::Null);
            next_path = selection.path.clone();
            next_path.push(Step::Index(index as i64));
            expand_target(
                &TargetSelection {
                    value: child,
                    path: next_path,
                },
                tail,
                out,
                work,
            )
        }
        Step::Each => expand_each(selection, tail, out, work),
    }
}

fn expand_each(
    selection: &TargetSelection,
    tail: &[Step],
    out: &mut Vec<TargetSelection>,
    work: &mut ByteBudget,
) -> Result<()> {
    match &selection.value {
        Value::Array(array) => {
            for (index, child) in array.iter().enumerate() {
                let mut next_path = selection.path.clone();
                next_path.push(Step::Index(index as i64));
                expand_target(
                    &TargetSelection {
                        value: child.clone(),
                        path: next_path,
                    },
                    tail,
                    out,
                    work,
                )?;
            }
            Ok(())
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for key in keys {
                let mut next_path = selection.path.clone();
                next_path.push(Step::Field(key.clone()));
                expand_target(
                    &TargetSelection {
                        value: map.get(key).cloned().unwrap_or(Value::Null),
                        path: next_path,
                    },
                    tail,
                    out,
                    work,
                )?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}
