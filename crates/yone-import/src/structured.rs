//! Bounded structured-data decoding (YAML and JSON) into a private tree with
//! strict duplicate-key, tag, alias, depth, and node limits.

use crate::{
    ImportError, MAX_STRUCTURED_NODES, MAX_YAML_ALIASES, MAX_YAML_ANCHORS, MAX_YAML_DEPTH,
};
use serde::de::{self, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, Visitor};
use std::cell::RefCell;
use std::collections::HashSet;
use std::fmt;
use std::rc::Rc;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Val {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Float(f64),
    Str(String),
    Seq(Vec<Val>),
    Map(Vec<(String, Val)>),
}

impl Val {
    pub(crate) fn as_map(&self) -> Option<&[(String, Val)]> {
        match self {
            Val::Map(items) => Some(items),
            _ => None,
        }
    }
}

pub(crate) fn map_get<'a>(entries: &'a [(String, Val)], key: &str) -> Option<&'a Val> {
    entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LimitKind {
    Nodes,
    Depth,
    DuplicateKey,
    UnsupportedTag,
    InvalidKey,
}

#[derive(Debug, Default)]
struct Budget {
    nodes: usize,
    depth: usize,
    limit: Option<LimitKind>,
}

impl Budget {
    fn set_limit(&mut self, kind: LimitKind) {
        if self.limit.is_none() {
            self.limit = Some(kind);
        }
    }
}

type SharedBudget = Rc<RefCell<Budget>>;

fn limit_error<E: de::Error>(budget: &SharedBudget, kind: LimitKind) -> E {
    budget.borrow_mut().set_limit(kind);
    E::custom("import structural limit")
}

struct ValSeed {
    budget: SharedBudget,
}

impl<'de> DeserializeSeed<'de> for ValSeed {
    type Value = Val;

    fn deserialize<D>(self, deserializer: D) -> Result<Val, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(ValVisitor {
            budget: self.budget,
        })
    }
}

struct ValVisitor {
    budget: SharedBudget,
}

impl ValVisitor {
    fn node<E: de::Error>(&self) -> Result<(), E> {
        let mut b = self.budget.borrow_mut();
        if b.limit.is_some() {
            return Err(E::custom("import structural limit"));
        }
        b.nodes = b.nodes.saturating_add(1);
        if b.nodes > MAX_STRUCTURED_NODES {
            b.set_limit(LimitKind::Nodes);
            return Err(E::custom("import structural limit"));
        }
        Ok(())
    }

    fn enter_container<E: de::Error>(&self) -> Result<(), E> {
        let mut b = self.budget.borrow_mut();
        b.depth = b.depth.saturating_add(1);
        if b.depth > MAX_YAML_DEPTH {
            b.set_limit(LimitKind::Depth);
            return Err(E::custom("import structural limit"));
        }
        Ok(())
    }

    fn leave_container(&self) {
        let mut b = self.budget.borrow_mut();
        b.depth = b.depth.saturating_sub(1);
    }
}

impl<'de> Visitor<'de> for ValVisitor {
    type Value = Val;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded YAML or JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Val, E> {
        self.node()?;
        Ok(Val::Bool(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Val, E> {
        self.node()?;
        Ok(Val::Int(v))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Val, E> {
        self.node()?;
        Ok(Val::UInt(v))
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Val, E> {
        self.node()?;
        Ok(Val::Float(v))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Val, E> {
        self.node()?;
        Ok(Val::Str(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Val, E> {
        self.node()?;
        Ok(Val::Str(v))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Val, E> {
        self.node()?;
        Ok(Val::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Val, E> {
        self.node()?;
        Ok(Val::Null)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Val, D::Error>
    where
        D: Deserializer<'de>,
    {
        ValSeed {
            budget: self.budget,
        }
        .deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Val, A::Error>
    where
        A: SeqAccess<'de>,
    {
        self.node()?;
        self.enter_container()?;
        let mut items = Vec::new();
        while let Some(v) = seq.next_element_seed(ValSeed {
            budget: self.budget.clone(),
        })? {
            items.push(v);
        }
        self.leave_container();
        Ok(Val::Seq(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Val, A::Error>
    where
        A: MapAccess<'de>,
    {
        self.node()?;
        self.enter_container()?;
        let mut seen: HashSet<String> = HashSet::new();
        let mut entries = Vec::new();
        while let Some(key) = map.next_key_seed(ValSeed {
            budget: self.budget.clone(),
        })? {
            let Val::Str(key) = key else {
                return Err(limit_error(&self.budget, LimitKind::InvalidKey));
            };
            if !seen.insert(key.clone()) {
                return Err(limit_error(&self.budget, LimitKind::DuplicateKey));
            }
            let value = map.next_value_seed(ValSeed {
                budget: self.budget.clone(),
            })?;
            entries.push((key, value));
        }
        self.leave_container();
        Ok(Val::Map(entries))
    }

    fn visit_enum<A>(self, _data: A) -> Result<Val, A::Error>
    where
        A: EnumAccess<'de>,
    {
        Err(limit_error(&self.budget, LimitKind::UnsupportedTag))
    }

    fn visit_bytes<E: de::Error>(self, _v: &[u8]) -> Result<Val, E> {
        Err(limit_error(&self.budget, LimitKind::UnsupportedTag))
    }

    fn visit_byte_buf<E: de::Error>(self, _v: Vec<u8>) -> Result<Val, E> {
        Err(limit_error(&self.budget, LimitKind::UnsupportedTag))
    }
}

fn is_block_header_tail(rest: &str) -> bool {
    let mut chars = rest.chars().peekable();
    let mut indicators = 0;
    while let Some(&c) = chars.peek() {
        if matches!(c, '+' | '-' | '1'..='9') && indicators < 2 {
            chars.next();
            indicators += 1;
        } else {
            break;
        }
    }
    while matches!(chars.peek(), Some(' ' | '\t')) {
        chars.next();
    }
    matches!(chars.next(), None | Some('#'))
}

/// Conservative lexical pre-scan for YAML anchor/alias indicators outside
/// quoted scalars, comments, and block scalars. It exists to bound alias
/// expansion before serde_yaml resolves aliases.
fn scan_yaml_aliases(input: &str) -> Result<(), ImportError> {
    let mut anchors = 0usize;
    let mut aliases = 0usize;
    let mut block_parent_indent: Option<usize> = None;
    for raw_line in input.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let indent = line.bytes().take_while(|b| *b == b' ').count();
        if let Some(parent) = block_parent_indent {
            if line.trim().is_empty() {
                continue;
            }
            if indent > parent {
                continue;
            }
            block_parent_indent = None;
        }
        let bytes = line.as_bytes();
        let mut i = 0usize;
        let mut in_single = false;
        let mut in_double = false;
        let mut prev_nonspace: Option<u8> = None;
        let mut block_header = false;
        while i < bytes.len() {
            let b = bytes[i];
            if in_single {
                if b == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    in_single = false;
                }
                i += 1;
                continue;
            }
            if in_double {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    in_double = false;
                }
                i += 1;
                continue;
            }
            match b {
                b'\'' => {
                    in_single = true;
                    prev_nonspace = Some(b);
                    i += 1;
                }
                b'"' => {
                    in_double = true;
                    prev_nonspace = Some(b);
                    i += 1;
                }
                b'#' if prev_nonspace.is_none()
                    || matches!(bytes.get(i.wrapping_sub(1)), Some(b' ' | b'\t')) =>
                {
                    break;
                }
                b'&' | b'*' => {
                    let boundary = prev_nonspace
                        .map(|p| {
                            matches!(p, b' ' | b'\t' | b':' | b'-' | b'?' | b',' | b'[' | b'{')
                        })
                        .unwrap_or(true);
                    let next_ok = bytes
                        .get(i + 1)
                        .map(|n| {
                            !n.is_ascii_whitespace()
                                && !matches!(n, b',' | b'[' | b']' | b'{' | b'}')
                        })
                        .unwrap_or(false);
                    if boundary && next_ok {
                        let mut j = i + 1;
                        while j < bytes.len()
                            && !bytes[j].is_ascii_whitespace()
                            && !matches!(bytes[j], b',' | b'[' | b']' | b'{' | b'}')
                        {
                            j += 1;
                        }
                        if b == b'&' {
                            anchors += 1;
                        } else {
                            aliases += 1;
                        }
                        if anchors > MAX_YAML_ANCHORS || aliases > MAX_YAML_ALIASES {
                            return Err(ImportError::YamlAliasLimit);
                        }
                        i = j;
                        prev_nonspace = Some(b'x');
                    } else {
                        prev_nonspace = Some(b);
                        i += 1;
                    }
                }
                b'|' | b'>'
                    if prev_nonspace
                        .map(|p| matches!(p, b' ' | b'\t' | b':' | b'-' | b'?'))
                        .unwrap_or(true) =>
                {
                    if is_block_header_tail(&line[i + 1..]) {
                        block_header = true;
                        break;
                    }
                    prev_nonspace = Some(b);
                    i += 1;
                }
                b' ' | b'\t' => i += 1,
                _ => {
                    prev_nonspace = Some(b);
                    i += 1;
                }
            }
        }
        if block_header {
            block_parent_depth_guard(&mut block_parent_indent, indent);
        }
    }
    Ok(())
}

fn block_parent_depth_guard(slot: &mut Option<usize>, indent: usize) {
    *slot = Some(indent);
}

pub(crate) fn parse_yaml_document(input: &str) -> Result<Val, ImportError> {
    scan_yaml_aliases(input)?;
    let budget: SharedBudget = Rc::new(RefCell::new(Budget::default()));
    let seed = ValSeed {
        budget: budget.clone(),
    };
    let de = serde_yaml::Deserializer::from_str(input);
    match seed.deserialize(de) {
        Ok(v) => Ok(v),
        Err(_) => {
            let limit = budget.borrow().limit;
            Err(match limit {
                Some(LimitKind::Nodes) => ImportError::YamlNodeLimit,
                Some(LimitKind::Depth) => ImportError::YamlDepthLimit,
                Some(LimitKind::DuplicateKey) => ImportError::YamlDuplicateKey,
                Some(LimitKind::UnsupportedTag) => ImportError::YamlUnsupportedTag,
                _ => ImportError::InvalidYaml,
            })
        }
    }
}

pub(crate) fn parse_json_document(input: &str) -> Result<Val, ImportError> {
    let budget: SharedBudget = Rc::new(RefCell::new(Budget::default()));
    let seed = ValSeed {
        budget: budget.clone(),
    };
    let mut de = serde_json::Deserializer::from_str(input);
    let result = seed.deserialize(&mut de).and_then(|v| de.end().map(|()| v));
    match result {
        Ok(v) => Ok(v),
        Err(_) => {
            let limit = budget.borrow().limit;
            Err(match limit {
                Some(LimitKind::Nodes | LimitKind::Depth) => ImportError::JsonLimitExceeded,
                Some(LimitKind::DuplicateKey) => ImportError::DuplicateParameter,
                _ => ImportError::InvalidJson,
            })
        }
    }
}

/// True when a (trimmed) line starts a top-level YAML mapping entry such as
/// `mixed-port: 7890` or `"log-level": info`. Share URIs and plain
/// `user:pass@host:port` lines do not match because their first colon is not
/// followed by whitespace or end-of-line.
fn is_yaml_mapping_start(line: &str) -> bool {
    let bytes = line.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if bytes[0] == b'"' || bytes[0] == b'\'' {
        let quote = bytes[0];
        let mut i = 1usize;
        while i < bytes.len() {
            let b = bytes[i];
            if quote == b'"' && b == b'\\' {
                i += 2;
                continue;
            }
            if b == quote {
                if quote == b'\'' && bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                let rest = line[i + 1..].trim_start_matches([' ', '\t']);
                let Some(after) = rest.strip_prefix(':') else {
                    return false;
                };
                return after.is_empty() || after.starts_with([' ', '\t', '#']);
            }
            i += 1;
        }
        return false;
    }
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.') {
            i += 1;
        } else {
            break;
        }
    }
    if i == 0 || bytes.get(i) != Some(&b':') {
        return false;
    }
    let rest = &line[i + 1..];
    rest.is_empty() || rest.starts_with([' ', '\t', '#'])
}

/// Heuristic: true when the trimmed text has a top-level `proxies:` key,
/// begins with a YAML document marker, or starts with a YAML mapping entry
/// (for example a Clash config lacking `proxies:`, which should surface as
/// `YamlMissingProxies`).
pub(crate) fn looks_like_yaml(text: &str) -> bool {
    let mut first_content = true;
    for raw_line in text.lines() {
        let line = raw_line.trim_start_matches([' ', '\t']);
        let line = line.trim_end_matches([' ', '\t', '\r']);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if first_content {
            first_content = false;
            if line == "---" || line.starts_with("--- ") {
                return true;
            }
            if is_yaml_mapping_start(line) {
                return true;
            }
        }
        let key = line
            .strip_prefix("\"proxies\"")
            .or_else(|| line.strip_prefix("'proxies'"))
            .or_else(|| line.strip_prefix("proxies"));
        if let Some(rest) = key {
            let rest = rest.trim_start_matches([' ', '\t']);
            if let Some(after_colon) = rest.strip_prefix(':') {
                let ok = after_colon.is_empty() || after_colon.starts_with([' ', '\t', '#']);
                if ok {
                    return true;
                }
            }
        }
    }
    false
}
