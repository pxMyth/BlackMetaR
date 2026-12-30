mod tokens;

use self::tokens::{decode_body, decode_string, interpolation_end, lex, string_body};

use super::{
    BinOp, Comparison, Expr, MapEntry, Statement, Step, StringPart, Target, TargetStage, UpdateOp,
};
use crate::error::{ConfigError, Result};
use serde_json::Value;

use super::value::depth_limit;

pub(super) fn program(text: &str) -> Result<Option<Vec<Statement>>> {
    match lex(text).and_then(|tokens| Parser::new(tokens).program()) {
        Ok(program) => Ok(Some(program)),
        Err(ParseError::Unsupported) => Ok(None),
        Err(ParseError::Invalid(message)) => Err(ConfigError::new(message)),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Dot,
    Ident,
    String,
    Number,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Comma,
    Semicolon,
    Colon,
    Pipe,
    Assign,
    UpdateAssign,
    AddAssign,
    SubAssign,
    MulAssign,
    Plus,
    Minus,
    Star,
    Slash,
    Modulo,
    Alt,
    Equal,
    NotEqual,
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
    Eof,
}

#[derive(Clone, Debug)]
struct Token {
    kind: Kind,
    text: String,
}

#[derive(Debug)]
enum ParseError {
    Unsupported,
    Invalid(String),
}

type Parsed<T> = Result<T, ParseError>;

impl ParseError {
    fn invalid(message: impl Into<String>) -> Self {
        ParseError::Invalid(message.into())
    }
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self { tokens, pos: 0 }
    }

    fn program(mut self) -> Parsed<Vec<Statement>> {
        if self.peek().kind == Kind::Eof {
            return Err(ParseError::invalid("expression is empty"));
        }
        let mut program = Vec::new();
        loop {
            program.push(self.statement()?);
            if !self.eat(Kind::Pipe) {
                break;
            }
            if self.peek().kind == Kind::Eof {
                return Err(ParseError::invalid("expected an expression after pipe"));
            }
        }
        if self.peek().kind == Kind::Eof {
            Ok(program)
        } else {
            Err(ParseError::invalid(format!(
                "unexpected {:?} after expression",
                self.peek().text
            )))
        }
    }

    fn statement(&mut self) -> Parsed<Statement> {
        if self.keyword("del") {
            return self.delete();
        }
        if !self.starts_assignment() {
            return Ok(Statement::Filter(self.union(true)?));
        }
        let (path, target) = if self.peek().kind == Kind::LParen {
            (Vec::new(), Some(self.target()?))
        } else {
            (self.path()?, None)
        };
        let op = self.update_op().ok_or_else(|| {
            ParseError::invalid("expected an assignment operator after the target path")
        })?;
        let rhs = self.value(false)?;
        Ok(Statement::Assign {
            path,
            target,
            op,
            rhs,
        })
    }

    fn delete(&mut self) -> Parsed<Statement> {
        let start = self.pos;
        if self.eat(Kind::LParen) {
            let mut paths = Vec::new();
            loop {
                paths.push(self.path()?);
                if !self.eat(Kind::Comma) {
                    break;
                }
            }
            if self.eat(Kind::RParen) {
                if paths.iter().any(|path| path.is_empty()) {
                    return Err(ParseError::invalid(
                        "del(.) cannot be represented by a mapping override",
                    ));
                }
                return Ok(Statement::Delete(paths));
            }
        }
        self.pos = start;
        Err(ParseError::invalid("expected '(' after del"))
    }

    fn starts_assignment(&mut self) -> bool {
        let start = self.pos;
        let result = if self.peek().kind == Kind::Dot {
            self.path().is_ok() && self.peek().kind.is_assignment()
        } else if self.peek().kind == Kind::LParen {
            let mut depth = 0usize;
            let mut found = false;
            for index in self.pos..self.tokens.len() {
                match self.tokens[index].kind {
                    Kind::LParen => depth += 1,
                    Kind::RParen => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            found = self
                                .tokens
                                .get(index + 1)
                                .is_some_and(|token| token.kind.is_assignment());
                            break;
                        }
                    }
                    _ => {}
                }
            }
            found
        } else {
            false
        };
        self.pos = start;
        result
    }

    fn target(&mut self) -> Parsed<Target> {
        self.expect(Kind::LParen, "expected '('")?;
        let mut stages = Vec::new();
        loop {
            if self.keyword("select") {
                self.expect(Kind::LParen, "expected '(' after select")?;
                let test = self.value(true)?;
                self.expect(Kind::RParen, "expected ')' after select condition")?;
                stages.push(TargetStage::Test(test));
            } else {
                let path = self.path()?;
                if path.is_empty() {
                    return Err(ParseError::invalid("target path is empty"));
                }
                stages.push(TargetStage::Path(path));
            }
            if !self.eat(Kind::Pipe) {
                break;
            }
        }
        self.expect(Kind::RParen, "expected ')' after assignment target")?;
        if !stages
            .iter()
            .any(|stage| matches!(stage, TargetStage::Path(_)))
        {
            return Err(ParseError::invalid(
                "conditional assignment must select a path",
            ));
        }
        Ok(Target { stages })
    }

    fn path(&mut self) -> Parsed<Vec<Step>> {
        self.expect(Kind::Dot, "expected a path starting with '.'")?;
        let mut steps = Vec::new();
        if matches!(self.peek().kind, Kind::Ident | Kind::String) {
            let token = self.next();
            steps.push(self.field(&token)?);
        }
        loop {
            check_depth(steps.len())?;
            match self.peek().kind {
                Kind::Dot => {
                    self.next();
                    let token = self.next();
                    if !matches!(token.kind, Kind::Ident | Kind::String) {
                        return Err(ParseError::Unsupported);
                    }
                    steps.push(self.field(&token)?);
                }
                Kind::LBracket => {
                    self.next();
                    if self.eat(Kind::RBracket) {
                        steps.push(Step::Each);
                        continue;
                    }
                    let token = self.next();
                    match token.kind {
                        Kind::String | Kind::Ident => steps.push(self.field(&token)?),
                        Kind::Number => steps.push(parse_index(&token)?),
                        Kind::Minus => {
                            let number = self.next();
                            if number.kind != Kind::Number {
                                return Err(ParseError::invalid(
                                    "expected an array index after '-'",
                                ));
                            }
                            let text = format!("-{}", number.text);
                            let index = text.parse::<i64>().map_err(|_| {
                                ParseError::invalid(format!("invalid array index {text:?}"))
                            })?;
                            steps.push(Step::Index(index));
                        }
                        _ => {
                            return Err(ParseError::invalid(
                                "expected a field name or array index",
                            ));
                        }
                    }
                    self.expect(Kind::RBracket, "expected ']' after path index")?;
                }
                _ => break,
            }
        }
        Ok(steps)
    }

    fn field(&self, token: &Token) -> Parsed<Step> {
        match token.kind {
            Kind::Ident => Ok(Step::Field(token.text.clone())),
            Kind::String => Ok(Step::Field(decode_string(&token.text)?)),
            _ => Err(ParseError::Unsupported),
        }
    }

    fn value(&mut self, allow_low: bool) -> Parsed<Expr> {
        if let Some(update) = self.value_update()? {
            return Ok(update);
        }
        if !allow_low {
            return self.alternative();
        }
        let first = self.or()?;
        if self.peek().kind != Kind::Pipe {
            return Ok(first);
        }
        let mut stages = vec![first];
        while self.eat(Kind::Pipe) {
            let stage = match self.value_update()? {
                Some(update) => update,
                None => self.or()?,
            };
            stages.push(stage);
        }
        Ok(Expr::Pipe(stages))
    }

    fn value_update(&mut self) -> Parsed<Option<Expr>> {
        if self.peek().kind != Kind::Dot {
            return Ok(None);
        }
        let start = self.pos;
        let path = match self.path() {
            Ok(path) => path,
            Err(_) => {
                self.pos = start;
                return Ok(None);
            }
        };
        let Some(op) = self.update_op() else {
            self.pos = start;
            return Ok(None);
        };
        let rhs = self.value(false)?;
        Ok(Some(Expr::Update {
            path,
            op,
            rhs: Box::new(rhs),
        }))
    }

    fn union(&mut self, allow_low: bool) -> Parsed<Expr> {
        let first = self.value(allow_low)?;
        if self.peek().kind != Kind::Comma {
            return Ok(first);
        }
        let mut values = vec![first];
        while self.eat(Kind::Comma) {
            values.push(self.value(allow_low)?);
        }
        Ok(Expr::Union(values))
    }

    fn or(&mut self) -> Parsed<Expr> {
        let mut left = self.and()?;
        while self.keyword("or") {
            let right = self.and()?;
            left = Expr::binary(BinOp::Or, left, right);
        }
        Ok(left)
    }

    fn and(&mut self) -> Parsed<Expr> {
        let mut left = self.alternative()?;
        while self.keyword("and") {
            let right = self.alternative()?;
            left = Expr::binary(BinOp::And, left, right);
        }
        Ok(left)
    }

    fn alternative(&mut self) -> Parsed<Expr> {
        let mut left = self.comparison()?;
        while self.eat(Kind::Alt) {
            let right = self.comparison()?;
            left = Expr::binary(BinOp::Alternative, left, right);
        }
        Ok(left)
    }

    fn comparison(&mut self) -> Parsed<Expr> {
        let mut left = self.additive()?;
        loop {
            let op = match self.peek().kind {
                Kind::Equal => Comparison::Equal,
                Kind::NotEqual => Comparison::NotEqual,
                Kind::Less => Comparison::Less,
                Kind::LessEqual => Comparison::LessEqual,
                Kind::Greater => Comparison::Greater,
                Kind::GreaterEqual => Comparison::GreaterEqual,
                _ => break,
            };
            self.next();
            let right = self.additive()?;
            left = Expr::binary(BinOp::Comparison(op), left, right);
        }
        Ok(left)
    }

    fn additive(&mut self) -> Parsed<Expr> {
        let mut left = self.multiplicative()?;
        loop {
            let op = match self.peek().kind {
                Kind::Plus => BinOp::Add,
                Kind::Minus => BinOp::Sub,
                _ => break,
            };
            self.next();
            left = Expr::binary(op, left, self.multiplicative()?);
        }
        Ok(left)
    }

    fn multiplicative(&mut self) -> Parsed<Expr> {
        let mut left = self.unary()?;
        loop {
            let op = match self.peek().kind {
                Kind::Star => BinOp::Mul,
                Kind::Slash => BinOp::Div,
                Kind::Modulo => BinOp::Mod,
                _ => break,
            };
            self.next();
            left = Expr::binary(op, left, self.unary()?);
        }
        Ok(left)
    }

    fn unary(&mut self) -> Parsed<Expr> {
        if self.eat(Kind::Minus) {
            let number = self.next();
            if number.kind != Kind::Number {
                return Err(ParseError::invalid(
                    "unary '-' is only supported for number literals",
                ));
            }
            return Ok(Expr::Literal(parse_number(&format!("-{}", number.text))?));
        }
        self.primary()
    }

    fn primary(&mut self) -> Parsed<Expr> {
        let token = self.next();
        match token.kind {
            Kind::Dot => {
                self.pos -= 1;
                let path = self.path()?;
                Ok(Expr::Read(path))
            }
            Kind::String => self.string(&token),
            Kind::Number => Ok(Expr::Literal(parse_number(&token.text)?)),
            Kind::LParen => {
                let value = self.union(true)?;
                self.expect(Kind::RParen, "expected ')'")?;
                Ok(value)
            }
            Kind::LBracket => self.array(),
            Kind::LBrace => self.mapping(),
            Kind::Ident => self.identifier(&token),
            _ => Err(ParseError::invalid("expected an expression value")),
        }
    }

    fn array(&mut self) -> Parsed<Expr> {
        let mut values = Vec::new();
        if self.eat(Kind::RBracket) {
            return Ok(Expr::Array(values));
        }
        loop {
            values.push(self.value(true)?);
            if !self.eat(Kind::Comma) {
                break;
            }
        }
        self.expect(Kind::RBracket, "expected ']' after array")?;
        Ok(Expr::Array(values))
    }

    fn mapping(&mut self) -> Parsed<Expr> {
        let mut entries = Vec::new();
        if self.eat(Kind::RBrace) {
            return Ok(Expr::Mapping(entries));
        }
        loop {
            let key = self.next();
            if key.kind != Kind::String {
                return Err(ParseError::invalid("expected a quoted mapping key"));
            }
            self.expect(Kind::Colon, "expected ':' after mapping key")?;
            entries.push(MapEntry {
                key: decode_string(&key.text)?,
                value: self.value(true)?,
            });
            if !self.eat(Kind::Comma) {
                break;
            }
        }
        self.expect(Kind::RBrace, "expected '}' after mapping")?;
        Ok(Expr::Mapping(entries))
    }

    fn identifier(&mut self, token: &Token) -> Parsed<Expr> {
        match token.text.as_str() {
            "true" => return Ok(Expr::Literal(Value::Bool(true))),
            "false" => return Ok(Expr::Literal(Value::Bool(false))),
            "null" | "~" => return Ok(Expr::Literal(Value::Null)),
            _ => {}
        }
        let mut args = Vec::new();
        if self.eat(Kind::LParen) && !self.eat(Kind::RParen) {
            loop {
                args.push(self.value(true)?);
                if !self.eat(Kind::Comma) && !self.eat(Kind::Semicolon) {
                    break;
                }
            }
            self.expect(Kind::RParen, "expected ')' after function arguments")?;
        }
        match token.text.as_str() {
            "map" | "filter" | "map_values" | "to_entries" | "from_entries" | "with_entries"
            | "any_c" | "all_c" => Ok(Expr::StreamFn(token.text.clone(), args)),
            name if is_function(name) => Ok(Expr::Function(name.to_owned(), args)),
            _ => Err(ParseError::Unsupported),
        }
    }

    fn string(&mut self, token: &Token) -> Parsed<Expr> {
        let raw = string_body(&token.text)?;
        let mut parts = Vec::new();
        let mut start = 0usize;
        let mut pos = 0usize;
        let bytes = raw.as_bytes();
        while pos < bytes.len() {
            if bytes[pos] != b'\\' || pos + 1 >= bytes.len() {
                pos += 1;
                continue;
            }
            match bytes[pos + 1] {
                b'\\' => pos += 2,
                b'(' => {
                    let literal = decode_body(&raw[start..pos])?;
                    if !literal.is_empty() {
                        parts.push(StringPart::Literal(literal));
                    }
                    let end = interpolation_end(raw, pos + 2)?;
                    let inner = raw[pos + 2..end].replace("\\\"", "\"");
                    parts.push(StringPart::Expr(parse_expression(&inner)?));
                    pos = end + 1;
                    start = pos;
                }
                _ => pos += 2,
            }
        }
        let literal = decode_body(&raw[start..])?;
        if parts.is_empty() {
            return Ok(Expr::Literal(Value::String(literal)));
        }
        if !literal.is_empty() {
            parts.push(StringPart::Literal(literal));
        }
        Ok(Expr::String(parts))
    }

    fn update_op(&mut self) -> Option<UpdateOp> {
        let op = match self.peek().kind {
            Kind::Assign => UpdateOp::Assign,
            Kind::UpdateAssign => UpdateOp::Update,
            Kind::AddAssign => UpdateOp::Add,
            Kind::SubAssign => UpdateOp::Sub,
            Kind::MulAssign => UpdateOp::Mul,
            _ => return None,
        };
        self.next();
        Some(op)
    }

    fn expect(&mut self, kind: Kind, message: &str) -> Parsed<()> {
        let token = self.next();
        if token.kind == kind {
            Ok(())
        } else {
            Err(ParseError::invalid(message))
        }
    }

    fn keyword(&mut self, word: &str) -> bool {
        if self.peek().kind == Kind::Ident && self.peek().text == word {
            self.next();
            true
        } else {
            false
        }
    }

    fn eat(&mut self, kind: Kind) -> bool {
        if self.peek().kind == kind {
            self.next();
            true
        } else {
            false
        }
    }

    fn peek(&self) -> &Token {
        static EOF: Token = Token::EOF;
        self.tokens
            .get(self.pos)
            .or_else(|| self.tokens.last())
            .unwrap_or(&EOF)
    }

    fn next(&mut self) -> Token {
        let token = self.peek().clone();
        if token.kind != Kind::Eof {
            self.pos = (self.pos + 1).min(self.tokens.len());
        }
        token
    }
}

impl Kind {
    fn is_assignment(self) -> bool {
        matches!(
            self,
            Kind::Assign | Kind::UpdateAssign | Kind::AddAssign | Kind::SubAssign | Kind::MulAssign
        )
    }
}

impl Token {
    const EOF: Token = Token {
        kind: Kind::Eof,
        text: String::new(),
    };
}

impl Expr {
    fn binary(op: BinOp, left: Expr, right: Expr) -> Expr {
        Expr::Binary(Box::new(left), op, Box::new(right))
    }
}

fn parse_expression(text: &str) -> Parsed<Expr> {
    let tokens = lex(text)?;
    let mut parser = Parser::new(tokens);
    let value = parser.union(true)?;
    if parser.peek().kind != Kind::Eof {
        return Err(ParseError::invalid("unexpected trailing expression text"));
    }
    Ok(value)
}

fn is_function(name: &str) -> bool {
    matches!(
        name,
        "length"
            | "type"
            | "keys"
            | "has"
            | "contains"
            | "select"
            | "sub"
            | "test"
            | "split"
            | "join"
            | "upcase"
            | "downcase"
            | "trim"
            | "tostring"
            | "tonumber"
            | "not"
            | "reverse"
            | "sort"
            | "unique"
            | "flatten"
            | "any"
            | "all"
    )
}

fn parse_index(token: &Token) -> Parsed<Step> {
    let index = token
        .text
        .parse::<i64>()
        .map_err(|_| ParseError::invalid(format!("invalid array index {:?}", token.text)))?;
    Ok(Step::Index(index))
}

fn parse_number(text: &str) -> Parsed<Value> {
    if text.contains(['.', 'e', 'E']) {
        return text
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number)
            .ok_or_else(|| ParseError::invalid(format!("invalid numeric literal {text:?}")));
    }
    let (radix, digits) = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .map_or((10, text), |digits| (16, digits));
    let value = i64::from_str_radix(digits, radix)
        .map_err(|_| ParseError::invalid(format!("invalid numeric literal {text:?}")))?;
    Ok(Value::Number(serde_json::Number::from(value)))
}

fn check_depth(depth: usize) -> Parsed<()> {
    if depth > depth_limit() {
        Err(ParseError::invalid(
            "expression exceeds the configuration nesting limit",
        ))
    } else {
        Ok(())
    }
}
