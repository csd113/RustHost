//! The subset of JSON Schema 2020-12 used for arguments, results, status and
//! settings.
//!
//! There are no references, patterns or combinators, so a schema can be read,
//! checked and shown without surprises. A keyword outside the subset is an
//! error when a package is built and when it is installed.

use std::{cmp::Ordering, collections::BTreeMap};

use serde_json::{Map, Number, Value};

use crate::problem::Problems;

const MAX_DEPTH: usize = 16;

const COMMON_KEYS: [&str; 5] = ["type", "enum", "default", "title", "description"];
const SETTING_KEYS: [&str; 3] = ["x-unit", "x-apply", "x-secret"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Object,
    Array,
    String,
    Integer,
    Number,
    Boolean,
}

impl Kind {
    const ALL: [(&'static str, Self); 6] = [
        ("object", Self::Object),
        ("array", Self::Array),
        ("string", Self::String),
        ("integer", Self::Integer),
        ("number", Self::Number),
        ("boolean", Self::Boolean),
    ];

    #[must_use]
    pub fn label(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(_, kind)| *kind == self)
            .map_or("value", |(name, _)| name)
    }

    const fn keywords(self) -> &'static [&'static str] {
        match self {
            Self::Object => &["properties", "required", "additionalProperties"],
            Self::Array => &["items", "minItems", "maxItems"],
            Self::String => &["minLength", "maxLength"],
            Self::Integer | Self::Number => &["minimum", "maximum"],
            Self::Boolean => &[],
        }
    }

    fn matches(self, value: &Value) -> bool {
        match self {
            Self::Object => value.is_object(),
            Self::Array => value.is_array(),
            Self::String => value.is_string(),
            Self::Integer => value.is_i64() || value.is_u64(),
            Self::Number => value.is_number(),
            Self::Boolean => value.is_boolean(),
        }
    }
}

/// When a changed setting takes effect.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Apply {
    #[default]
    NextJob,
    Restart,
}

/// Extra annotations of one setting.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SettingHints {
    pub unit: Option<String>,
    pub apply: Apply,
    pub secret: bool,
}

/// One checked schema.
#[derive(Debug, Clone, PartialEq)]
pub struct Schema {
    pub kind: Kind,
    pub title: Option<String>,
    pub description: Option<String>,
    pub default: Option<Value>,
    pub choices: Vec<Value>,
    pub minimum: Option<Number>,
    pub maximum: Option<Number>,
    /// Characters in a string or items in an array.
    pub min_length: Option<u64>,
    pub max_length: Option<u64>,
    pub items: Option<Box<Self>>,
    pub properties: BTreeMap<String, Self>,
    pub required: Vec<String>,
    /// Used only by the properties of a settings schema.
    pub hints: SettingHints,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Use {
    Data,
    Settings,
}

/// Keep failed batches from generating an error per element or echoing
/// arbitrarily long property paths into a reply.
#[derive(Default)]
struct Diagnostics(Vec<String>);

impl Diagnostics {
    const fn full(&self) -> bool {
        self.0.len() >= 16
    }

    fn push(&mut self, mut message: String) {
        if !self.full() {
            if message.len() > 512 {
                message.truncate(message.floor_char_boundary(512));
                message.push('…');
            }
            self.0.push(message);
            if self.full() {
                self.0.push("Stopped after 16 errors".to_owned());
            }
        }
    }
}

impl Schema {
    /// Read a schema for arguments, results or status.
    ///
    /// # Errors
    /// Lists every keyword or value outside the subset.
    pub fn parse(file: &str, bytes: &[u8]) -> Result<Self, Problems> {
        Self::read(file, bytes, Use::Data)
    }

    /// Read a settings schema: one object of scalar properties.
    ///
    /// # Errors
    /// Lists every keyword or value outside the subset.
    pub fn parse_settings(file: &str, bytes: &[u8]) -> Result<Self, Problems> {
        Self::read(file, bytes, Use::Settings)
    }

    fn read(file: &str, bytes: &[u8], usage: Use) -> Result<Self, Problems> {
        let value: Value = serde_json::from_slice(bytes).map_err(|error| {
            Problems::one("schema-syntax", file, format!("not valid JSON: {error}"))
        })?;
        let mut reader = Reader {
            problems: Problems::new(),
            usage,
        };
        let schema = reader.node(file, &value, 0);
        if let Some(schema) = &schema
            && schema.kind != Kind::Object
        {
            reader
                .problems
                .push("schema-root", file, "the outermost type must be \"object\"");
        }
        match (schema, reader.problems.is_empty()) {
            (Some(schema), true) => Ok(schema),
            _ => Err(reader.problems),
        }
    }

    /// Check a value. Each entry of the error names the place and the rule, and
    /// never repeats the value itself: it could be a secret or file content.
    ///
    /// # Errors
    /// Reports a bounded list of violated rules.
    pub fn check(&self, value: &Value) -> Result<(), Vec<String>> {
        let mut diagnostics = Diagnostics::default();
        self.check_at("", value, &mut diagnostics);
        let errors = diagnostics.0;
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    fn check_at(&self, at: &str, value: &Value, errors: &mut Diagnostics) {
        let place = if at.is_empty() { "the value" } else { at };
        if !self.kind.matches(value) {
            errors.push(format!("{place} must be of type {}", self.kind.label()));
            return;
        }
        if !self.choices.is_empty() && !self.choices.iter().any(|choice| equivalent(choice, value))
        {
            errors.push(format!("{place} must be one of the declared choices"));
        }
        match value {
            Value::Number(number) => {
                if let Some(minimum) = &self.minimum
                    && compare(number, minimum) == Ordering::Less
                {
                    errors.push(format!("{place} must be at least {minimum}"));
                }
                if let Some(maximum) = &self.maximum
                    && compare(number, maximum) == Ordering::Greater
                {
                    errors.push(format!("{place} must be at most {maximum}"));
                }
            }
            Value::String(text) => {
                self.check_length(place, text.chars().count(), "characters", errors);
            }
            Value::Array(items) => {
                self.check_length(place, items.len(), "items", errors);
                if let Some(schema) = &self.items {
                    for (index, item) in items.iter().enumerate() {
                        if errors.full() {
                            break;
                        }
                        schema.check_at(&format!("{at}[{index}]"), item, errors);
                    }
                }
            }
            Value::Object(fields) => self.check_fields(at, fields, errors),
            Value::Null | Value::Bool(_) => {}
        }
    }

    fn check_length(&self, place: &str, length: usize, unit: &str, errors: &mut Diagnostics) {
        let length = u64::try_from(length).unwrap_or(u64::MAX);
        if let Some(minimum) = self.min_length
            && length < minimum
        {
            errors.push(format!("{place} must have at least {minimum} {unit}"));
        }
        if let Some(maximum) = self.max_length
            && length > maximum
        {
            errors.push(format!("{place} must have at most {maximum} {unit}"));
        }
    }

    fn check_fields(&self, at: &str, fields: &Map<String, Value>, errors: &mut Diagnostics) {
        let child = |name: &str| {
            if at.is_empty() {
                name.to_owned()
            } else {
                format!("{at}.{name}")
            }
        };
        for name in &self.required {
            if errors.full() {
                return;
            }
            if !fields.contains_key(name) {
                errors.push(format!("{} is required", child(name)));
            }
        }
        for (name, value) in fields {
            if errors.full() {
                return;
            }
            match self.properties.get(name) {
                Some(schema) => schema.check_at(&child(name), value, errors),
                None => errors.push(format!("{} is not known", child(name))),
            }
        }
    }
}

/// JSON numbers have numeric equality even inside an object or array enum.
fn equivalent(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Number(a), Value::Number(b)) => compare(a, b).is_eq(),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| equivalent(x, y))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(key, x)| b.get(key).is_some_and(|y| equivalent(x, y)))
        }
        _ => left == right,
    }
}

fn compare(left: &Number, right: &Number) -> Ordering {
    let integers = (whole(left), whole(right));
    if let (Some(a), Some(b)) = integers {
        return a.cmp(&b);
    }
    // Conversion is monotone. Only a tie beyond the exact integer range
    // can hide a difference. Recover the exact integral float in that case.
    let floats = (left.as_f64(), right.as_f64());
    let order = floats.0.partial_cmp(&floats.1).unwrap_or(Ordering::Equal);
    if order.is_eq()
        && let Some(value) = floats.0
        && value.abs() >= 9_007_199_254_740_992.0
        && let (Some(integer), reverse) = match integers {
            (Some(a), _) => (Some(a), false),
            (_, b) => (b, true),
        }
        && let Ok(exact) = format!("{value:.0}").parse::<i128>()
    {
        let order = integer.cmp(&exact);
        return if reverse { order.reverse() } else { order };
    }
    order
}

fn whole(number: &Number) -> Option<i128> {
    number
        .as_i64()
        .map(i128::from)
        .or_else(|| number.as_u64().map(i128::from))
}

struct Reader {
    problems: Problems,
    usage: Use,
}

impl Reader {
    fn wrong(&mut self, at: &str, message: impl Into<String>) {
        self.problems.push("schema-invalid", at, message);
    }

    fn node(&mut self, at: &str, value: &Value, depth: usize) -> Option<Schema> {
        if depth > MAX_DEPTH {
            self.wrong(at, format!("schemas may be nested {MAX_DEPTH} levels deep"));
            return None;
        }
        let Some(node) = value.as_object() else {
            self.wrong(at, "a schema must be an object");
            return None;
        };
        let kind = node
            .get("type")
            .and_then(Value::as_str)
            .and_then(|name| Kind::ALL.iter().find(|(label, _)| *label == name))
            .map(|(_, kind)| *kind);
        let Some(kind) = kind else {
            self.wrong(
                at,
                "\"type\" must be one of object, array, string, integer, number, boolean",
            );
            return None;
        };
        let is_setting = self.usage == Use::Settings && depth == 1;
        for key in node.keys() {
            let known = COMMON_KEYS.contains(&key.as_str())
                || kind.keywords().contains(&key.as_str())
                || (is_setting && SETTING_KEYS.contains(&key.as_str()));
            if !known {
                self.problems.push_with_fix(
                    "schema-keyword",
                    format!("{at}/{key}"),
                    format!("\"{key}\" is not supported for type \"{}\"", kind.label()),
                    "Only the documented subset of JSON Schema can be used",
                );
            }
        }
        if is_setting && matches!(kind, Kind::Object | Kind::Array) {
            self.wrong(at, "a setting must be a string, number, integer or boolean");
        }
        let mut schema = Schema {
            kind,
            title: self.text(at, node, "title"),
            description: self.text(at, node, "description"),
            default: node.get("default").cloned(),
            choices: self.choices(at, node, kind),
            minimum: self.number(at, node, "minimum"),
            maximum: self.number(at, node, "maximum"),
            min_length: None,
            max_length: None,
            items: None,
            properties: BTreeMap::new(),
            required: Vec::new(),
            hints: SettingHints::default(),
        };
        let (shortest, longest) = if kind == Kind::Array {
            ("minItems", "maxItems")
        } else {
            ("minLength", "maxLength")
        };
        schema.min_length = self.length(at, node, shortest);
        schema.max_length = self.length(at, node, longest);
        match kind {
            Kind::Array => {
                if let Some(items) = node.get("items") {
                    schema.items = self
                        .node(&format!("{at}/items"), items, depth.saturating_add(1))
                        .map(Box::new);
                } else {
                    self.wrong(at, "an array needs \"items\"");
                }
            }
            Kind::Object => self.object(at, node, &mut schema, depth),
            _ => {}
        }
        if is_setting {
            schema.hints = self.hints(at, node, &schema);
            if matches!(kind, Kind::Integer | Kind::Number)
                && schema
                    .default
                    .iter()
                    .chain(&schema.choices)
                    .any(|value| value.is_u64() && !value.is_i64())
            {
                self.wrong(at, "integer settings must fit a signed 64-bit TOML integer");
            }
        }
        if let Some(default) = &schema.default
            && let Err(errors) = schema.check(default)
        {
            self.wrong(
                at,
                format!("the default is not valid: {}", errors.join("; ")),
            );
        }
        Some(schema)
    }

    fn object(&mut self, at: &str, node: &Map<String, Value>, schema: &mut Schema, depth: usize) {
        if node.get("additionalProperties") != Some(&Value::Bool(false)) {
            self.problems.push_with_fix(
                "schema-open-object",
                at,
                "every object must refuse unknown fields",
                "Add \"additionalProperties\": false",
            );
        }
        match node.get("properties") {
            None => {}
            Some(Value::Object(properties)) => {
                for (name, value) in properties {
                    let place = format!("{at}/properties/{name}");
                    if let Some(property) = self.node(&place, value, depth.saturating_add(1)) {
                        schema.properties.insert(name.clone(), property);
                    }
                }
            }
            Some(_) => self.wrong(at, "\"properties\" must be an object"),
        }
        match node.get("required") {
            None => {}
            Some(Value::Array(names)) => {
                for name in names {
                    match name.as_str() {
                        Some(name) if has_property(node, name) => {
                            schema.required.push(name.to_owned());
                        }
                        _ => self.wrong(
                            at,
                            format!("\"required\" names {name}, which is not in \"properties\""),
                        ),
                    }
                }
            }
            Some(_) => self.wrong(at, "\"required\" must be a list of names"),
        }
    }

    fn hints(&mut self, at: &str, node: &Map<String, Value>, schema: &Schema) -> SettingHints {
        let apply = match node.get("x-apply").map(Value::as_str) {
            None | Some(Some("next-job")) => Apply::NextJob,
            Some(Some("restart")) => Apply::Restart,
            Some(_) => {
                self.wrong(at, "\"x-apply\" must be \"next-job\" or \"restart\"");
                Apply::NextJob
            }
        };
        let secret = match node.get("x-secret") {
            None => false,
            Some(Value::Bool(secret)) => *secret,
            Some(_) => {
                self.wrong(at, "\"x-secret\" must be true or false");
                false
            }
        };
        if secret && (schema.kind != Kind::String || schema.default.is_some()) {
            self.wrong(at, "a secret must be a string without a default");
        }
        SettingHints {
            unit: self.text(at, node, "x-unit"),
            apply,
            secret,
        }
    }

    fn text(&mut self, at: &str, node: &Map<String, Value>, key: &str) -> Option<String> {
        match node.get(key) {
            None => None,
            Some(Value::String(text)) => Some(text.clone()),
            Some(_) => {
                self.wrong(at, format!("\"{key}\" must be text"));
                None
            }
        }
    }

    fn number(&mut self, at: &str, node: &Map<String, Value>, key: &str) -> Option<Number> {
        match node.get(key) {
            None => None,
            Some(Value::Number(number)) => Some(number.clone()),
            Some(_) => {
                self.wrong(at, format!("\"{key}\" must be a number"));
                None
            }
        }
    }

    fn length(&mut self, at: &str, node: &Map<String, Value>, key: &str) -> Option<u64> {
        let value = node.get(key)?;
        let length = value.as_u64();
        if length.is_none() {
            self.wrong(
                at,
                format!("\"{key}\" must be a whole number, zero or more"),
            );
        }
        length
    }

    fn choices(&mut self, at: &str, node: &Map<String, Value>, kind: Kind) -> Vec<Value> {
        match node.get("enum") {
            None => Vec::new(),
            Some(Value::Array(choices))
                if !choices.is_empty() && choices.iter().all(|choice| kind.matches(choice)) =>
            {
                choices.clone()
            }
            Some(_) => {
                self.wrong(at, "\"enum\" must be a list of values of the declared type");
                Vec::new()
            }
        }
    }
}

fn has_property(node: &Map<String, Value>, name: &str) -> bool {
    node.get("properties")
        .and_then(Value::as_object)
        .is_some_and(|properties| properties.contains_key(name))
}
