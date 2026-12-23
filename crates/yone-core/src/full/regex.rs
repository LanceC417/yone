//! Bounded, dependency-free regular expressions and wildcard matching for the
//! opt-in full-v2 profile. Patterns are compiled to a Thompson NFA so matching
//! is linear in input length times the bounded program size; there is no
//! backtracking and no unbounded repetition expansion.

use std::fmt;

/// Maximum source length of a DOMAIN-REGEX / group filter pattern (bytes).
pub const MAX_REGEX_LEN: usize = 256;
/// Maximum source length of a DOMAIN-WILDCARD pattern (bytes).
pub const MAX_WILDCARD_LEN: usize = 253;
const MAX_REGEX_STATES: usize = 4096;
const MAX_REGEX_AST_NODES: usize = 1024;
const MAX_REPEAT_BOUND: u32 = 512;
const MAX_GROUP_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
struct CharClass {
    negated: bool,
    ranges: Vec<(char, char)>,
    ci: bool,
    /// None means ranges; Some(true) is dot matching everything and
    /// Some(false) is dot not matching newline.
    dot: Option<bool>,
}

impl CharClass {
    fn literal(c: char, ci: bool) -> Self {
        Self {
            negated: false,
            ranges: vec![(c, c)],
            ci,
            dot: None,
        }
    }
    fn dot(dotall: bool) -> Self {
        Self {
            negated: false,
            ranges: Vec::new(),
            ci: false,
            dot: Some(dotall),
        }
    }
    fn matches(&self, ch: char) -> bool {
        if let Some(dotall) = self.dot {
            return dotall || ch != '\n';
        }
        let in_ranges = |c: char| self.ranges.iter().any(|(lo, hi)| c >= *lo && c <= *hi);
        let mut hit = in_ranges(ch);
        if !hit && self.ci {
            hit = in_ranges(ch.to_ascii_lowercase()) || in_ranges(ch.to_ascii_uppercase());
            if !hit {
                hit = ch.to_lowercase().any(&in_ranges) || ch.to_uppercase().any(&in_ranges);
            }
        }
        if self.negated {
            !hit
        } else {
            hit
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Inst {
    Char(CharClass, usize),
    Split(usize, usize),
    Jump(usize),
    AssertStart(usize),
    AssertEnd(usize),
    Accept,
}

/// A validated, bounded regular expression. Matching never allocates an
/// unbounded backtracking stack and cannot panic on malformed input.
#[derive(Clone, PartialEq, Eq)]
pub struct SafeRegex {
    source: String,
    program: Vec<Inst>,
    start: usize,
}

impl fmt::Debug for SafeRegex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SafeRegex")
            .field("pattern_len", &self.source.len())
            .field("states", &self.program.len())
            .finish()
    }
}

impl SafeRegex {
    /// Compile a pattern. Supported syntax: literals, dot, character classes
    /// with ranges and negation, \d \w \s and their negations, escapes,
    /// groups including (?:...), alternation, ^ and $, bounded * + ? {m,n}
    /// repetition, lazy suffixes (semantics are boolean), and (?i)/(?s)
    /// flags. Backreferences, look-around and other extensions are rejected.
    pub fn compile(pattern: &str) -> Result<Self, RegexCompileError> {
        if pattern.is_empty() || pattern.len() > MAX_REGEX_LEN {
            return Err(RegexCompileError);
        }
        if pattern.chars().any(|c| c.is_ascii_control() && c != '\t') {
            return Err(RegexCompileError);
        }
        let chars: Vec<char> = pattern.chars().collect();
        let mut parser = Parser {
            chars: &chars,
            pos: 0,
            flags: Flags::default(),
            nodes: 0,
        };
        let ast = parser.parse_alt(0)?;
        if parser.pos != chars.len() {
            return Err(RegexCompileError);
        }
        let mut compiler = Compiler {
            program: Vec::new(),
        };
        let frag = compiler.compile(&ast)?;
        let accept = compiler.emit(Inst::Accept)?;
        compiler.patch(frag.outs, accept)?;
        Ok(Self {
            source: pattern.to_owned(),
            program: compiler.program,
            start: frag.start,
        })
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn state_count(&self) -> usize {
        self.program.len()
    }

    /// Search for the pattern anywhere in the text (anchor with ^ and $ to
    /// require whole-string matching). Linear-time NFA simulation.
    pub fn is_match(&self, text: &str) -> bool {
        let chars: Vec<char> = text.chars().collect();
        let len = chars.len();
        let n = self.program.len();
        let mut visited = vec![false; n];
        let mut stack: Vec<usize> = Vec::new();
        let mut consuming: Vec<usize> = Vec::new();
        let mut next_raw: Vec<usize> = Vec::new();
        let mut raw: Vec<usize> = vec![self.start];
        let mut pos = 0usize;
        loop {
            for slot in visited.iter_mut() {
                *slot = false;
            }
            stack.clear();
            consuming.clear();
            for &pc in &raw {
                if pc < n && !visited[pc] {
                    visited[pc] = true;
                    stack.push(pc);
                }
            }
            let mut accepted = false;
            while let Some(pc) = stack.pop() {
                match self.program[pc] {
                    Inst::Char(_, _) => consuming.push(pc),
                    Inst::Accept => accepted = true,
                    Inst::Jump(to) => {
                        if to < n && !visited[to] {
                            visited[to] = true;
                            stack.push(to);
                        }
                    }
                    Inst::Split(a, b) => {
                        for to in [a, b] {
                            if to < n && !visited[to] {
                                visited[to] = true;
                                stack.push(to);
                            }
                        }
                    }
                    Inst::AssertStart(to) => {
                        if pos == 0 && to < n && !visited[to] {
                            visited[to] = true;
                            stack.push(to);
                        }
                    }
                    Inst::AssertEnd(to) => {
                        if pos == len && to < n && !visited[to] {
                            visited[to] = true;
                            stack.push(to);
                        }
                    }
                }
            }
            if accepted {
                return true;
            }
            if pos == len {
                return false;
            }
            let ch = chars[pos];
            next_raw.clear();
            for &pc in &consuming {
                if let Inst::Char(ref class, to) = self.program[pc] {
                    if class.matches(ch) && to < n {
                        next_raw.push(to);
                    }
                }
            }
            // Unanchored search: allow a fresh match attempt at every position.
            next_raw.push(self.start);
            raw.clear();
            raw.extend_from_slice(&next_raw);
            pos += 1;
        }
    }
}

/// Compilation failed. Deliberately carries no pattern or parser detail so it
/// can be surfaced without echoing configuration content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegexCompileError;

impl fmt::Display for RegexCompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid or unsupported regular expression")
    }
}
impl std::error::Error for RegexCompileError {}

#[derive(Clone, Copy)]
struct Flags {
    ci: bool,
    dotall: bool,
}
impl Default for Flags {
    fn default() -> Self {
        Self {
            ci: false,
            dotall: false,
        }
    }
}

enum Ast {
    Empty,
    Class(CharClass),
    Start,
    End,
    Concat(Vec<Ast>),
    Alt(Vec<Ast>),
    Repeat {
        node: Box<Ast>,
        min: u32,
        max: Option<u32>,
    },
}

struct Parser<'a> {
    chars: &'a [char],
    pos: usize,
    flags: Flags,
    nodes: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }
    fn new_node(&mut self) -> Result<(), RegexCompileError> {
        self.nodes += 1;
        if self.nodes > MAX_REGEX_AST_NODES {
            Err(RegexCompileError)
        } else {
            Ok(())
        }
    }
    fn parse_alt(&mut self, depth: usize) -> Result<Ast, RegexCompileError> {
        if depth > MAX_GROUP_DEPTH {
            return Err(RegexCompileError);
        }
        let mut branches = vec![self.parse_concat(depth)?];
        while self.peek() == Some('|') {
            self.bump();
            branches.push(self.parse_concat(depth)?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().expect("one branch"))
        } else {
            self.new_node()?;
            Ok(Ast::Alt(branches))
        }
    }
    fn parse_concat(&mut self, depth: usize) -> Result<Ast, RegexCompileError> {
        let mut items = Vec::new();
        while let Some(c) = self.peek() {
            if c == ')' || c == '|' {
                break;
            }
            if c == '{' || c == '}' {
                // A quantifier is only valid immediately after an atom and is
                // handled in parse_quantified. Bare braces are rejected.
                return Err(RegexCompileError);
            }
            let atom = self.parse_quantified(depth)?;
            items.push(atom);
        }
        match items.len() {
            0 => {
                self.new_node()?;
                Ok(Ast::Empty)
            }
            1 => Ok(items.pop().expect("one item")),
            _ => {
                self.new_node()?;
                Ok(Ast::Concat(items))
            }
        }
    }
    fn parse_quantified(&mut self, depth: usize) -> Result<Ast, RegexCompileError> {
        let atom = self.parse_atom(depth)?;
        let Some(c) = self.peek() else {
            return Ok(atom);
        };
        let (min, max) = match c {
            '*' => {
                self.bump();
                (0, None)
            }
            '+' => {
                self.bump();
                (1, None)
            }
            '?' => {
                self.bump();
                (0, Some(1))
            }
            '{' => {
                self.bump();
                let min = self.parse_bound()?;
                let max = if self.peek() == Some(',') {
                    self.bump();
                    if self.peek() == Some('}') {
                        None
                    } else {
                        Some(self.parse_bound()?)
                    }
                } else {
                    Some(min)
                };
                if self.peek() != Some('}') {
                    return Err(RegexCompileError);
                }
                self.bump();
                if let Some(m) = max {
                    if min > m {
                        return Err(RegexCompileError);
                    }
                }
                if min > MAX_REPEAT_BOUND || max.map_or(false, |m| m > MAX_REPEAT_BOUND) {
                    return Err(RegexCompileError);
                }
                (min, max)
            }
            _ => return Ok(atom),
        };
        // Lazy suffix is accepted because matching is boolean; possessive is
        // rejected rather than silently changing meaning for captures.
        if self.peek() == Some('?') {
            self.bump();
        } else if self.peek() == Some('+') {
            return Err(RegexCompileError);
        }
        match self.peek() {
            Some('*') | Some('+') | Some('?') | Some('{') => return Err(RegexCompileError),
            _ => {}
        }
        if matches!(atom, Ast::Start | Ast::End) {
            return Err(RegexCompileError);
        }
        self.new_node()?;
        Ok(Ast::Repeat {
            node: Box::new(atom),
            min,
            max,
        })
    }
    fn parse_bound(&mut self) -> Result<u32, RegexCompileError> {
        let start = self.pos;
        while self.peek().map_or(false, |c| c.is_ascii_digit()) {
            self.bump();
        }
        if self.pos == start || self.pos - start > 4 {
            return Err(RegexCompileError);
        }
        let s: String = self.chars[start..self.pos].iter().collect();
        if s.len() > 1 && s.starts_with('0') {
            return Err(RegexCompileError);
        }
        s.parse::<u32>().map_err(|_| RegexCompileError)
    }
    fn parse_atom(&mut self, depth: usize) -> Result<Ast, RegexCompileError> {
        let c = self.bump().ok_or(RegexCompileError)?;
        match c {
            '(' => {
                if self.peek() == Some('?') {
                    self.bump();
                    match self.bump() {
                        Some(':') => {
                            let saved = self.flags;
                            let inner = self.parse_alt(depth + 1)?;
                            if self.bump() != Some(')') {
                                return Err(RegexCompileError);
                            }
                            self.flags = saved;
                            return Ok(inner);
                        }
                        Some('i') => self.parse_flag_tail('i', false, depth),
                        Some('s') => self.parse_flag_tail('s', false, depth),
                        Some('-') => match self.bump() {
                            Some('i') => self.parse_flag_tail('i', true, depth),
                            Some('s') => self.parse_flag_tail('s', true, depth),
                            _ => Err(RegexCompileError),
                        },
                        _ => Err(RegexCompileError),
                    }
                } else {
                    let saved = self.flags;
                    let inner = self.parse_alt(depth + 1)?;
                    if self.bump() != Some(')') {
                        return Err(RegexCompileError);
                    }
                    self.flags = saved;
                    Ok(inner)
                }
            }
            ')' => Err(RegexCompileError),
            '[' => {
                let class = self.parse_class()?;
                self.new_node()?;
                Ok(Ast::Class(class))
            }
            '.' => {
                self.new_node()?;
                Ok(Ast::Class(CharClass::dot(self.flags.dotall)))
            }
            '^' => {
                self.new_node()?;
                Ok(Ast::Start)
            }
            '$' => {
                self.new_node()?;
                Ok(Ast::End)
            }
            '*' | '+' | '?' | '|' => Err(RegexCompileError),
            '\\' => {
                let atom = self.parse_escape(false)?;
                self.new_node()?;
                match atom {
                    EscapeAtom::Char(ch) => Ok(Ast::Class(CharClass::literal(ch, self.flags.ci))),
                    EscapeAtom::Class(mut class) => {
                        class.ci = self.flags.ci;
                        Ok(Ast::Class(class))
                    }
                }
            }
            other => {
                self.new_node()?;
                Ok(Ast::Class(CharClass::literal(other, self.flags.ci)))
            }
        }
    }
    fn parse_flag_tail(
        &mut self,
        flag: char,
        negative: bool,
        depth: usize,
    ) -> Result<Ast, RegexCompileError> {
        let value = !negative;
        let saved = self.flags;
        match flag {
            'i' => self.flags.ci = value,
            's' => self.flags.dotall = value,
            _ => return Err(RegexCompileError),
        }
        match self.bump() {
            Some(')') => {
                // Inline modifier applies to the remainder of this group.
                self.new_node()?;
                Ok(Ast::Empty)
            }
            Some(':') => {
                let inner = self.parse_alt(depth + 1)?;
                if self.bump() != Some(')') {
                    return Err(RegexCompileError);
                }
                self.flags = saved;
                Ok(inner)
            }
            _ => Err(RegexCompileError),
        }
    }
    fn parse_class(&mut self) -> Result<CharClass, RegexCompileError> {
        let mut negated = false;
        if self.peek() == Some('^') {
            self.bump();
            negated = true;
        }
        let mut ranges: Vec<(char, char)> = Vec::new();
        let mut first = true;
        loop {
            let Some(c) = self.peek() else {
                return Err(RegexCompileError);
            };
            if c == ']' && !first {
                self.bump();
                break;
            }
            first = false;
            let left = self.parse_class_atom()?;
            match left {
                EscapeAtom::Class(mut cl) => ranges.extend(cl.ranges.drain(..)),
                EscapeAtom::Char(lo) => {
                    if self.peek() == Some('-') && self.chars.get(self.pos + 1) != Some(&']') {
                        self.bump();
                        let right = self.parse_class_atom()?;
                        match right {
                            EscapeAtom::Char(hi) => {
                                if lo > hi {
                                    return Err(RegexCompileError);
                                }
                                ranges.push((lo, hi));
                            }
                            EscapeAtom::Class(_) => return Err(RegexCompileError),
                        }
                    } else {
                        ranges.push((lo, lo));
                    }
                }
            }
        }
        Ok(CharClass {
            negated,
            ranges,
            ci: self.flags.ci,
            dot: None,
        })
    }
    fn parse_class_atom(&mut self) -> Result<EscapeAtom, RegexCompileError> {
        let c = self.bump().ok_or(RegexCompileError)?;
        if c == '\\' {
            self.parse_escape(true)
        } else {
            Ok(EscapeAtom::Char(c))
        }
    }
    fn parse_escape(&mut self, in_class: bool) -> Result<EscapeAtom, RegexCompileError> {
        let c = self.bump().ok_or(RegexCompileError)?;
        let class = |ranges: Vec<(char, char)>, negated: bool| {
            EscapeAtom::Class(CharClass {
                negated,
                ranges,
                ci: false,
                dot: None,
            })
        };
        let digit = vec![('0', '9')];
        let word = vec![('a', 'z'), ('A', 'Z'), ('0', '9'), ('_', '_')];
        let space = vec![
            (' ', ' '),
            ('\t', '\t'),
            ('\n', '\n'),
            ('\r', '\r'),
            ('\x0b', '\x0b'),
            ('\x0c', '\x0c'),
        ];
        match c {
            'd' => Ok(class(digit, false)),
            'D' => {
                if in_class {
                    Err(RegexCompileError)
                } else {
                    Ok(class(digit, true))
                }
            }
            'w' => Ok(class(word, false)),
            'W' => {
                if in_class {
                    Err(RegexCompileError)
                } else {
                    Ok(class(word, true))
                }
            }
            's' => Ok(class(space, false)),
            'S' => {
                if in_class {
                    Err(RegexCompileError)
                } else {
                    Ok(class(space, true))
                }
            }
            'n' => Ok(EscapeAtom::Char('\n')),
            'r' => Ok(EscapeAtom::Char('\r')),
            't' => Ok(EscapeAtom::Char('\t')),
            'x' => {
                let mut value: u32 = 0;
                for _ in 0..2 {
                    let h = self.bump().ok_or(RegexCompileError)?;
                    let d = h.to_digit(16).ok_or(RegexCompileError)?;
                    value = value * 16 + d;
                }
                let ch = char::from_u32(value).ok_or(RegexCompileError)?;
                Ok(EscapeAtom::Char(ch))
            }
            ch if !ch.is_ascii_alphanumeric() => Ok(EscapeAtom::Char(ch)),
            _ => Err(RegexCompileError),
        }
    }
}

enum EscapeAtom {
    Char(char),
    Class(CharClass),
}

struct Fragment {
    start: usize,
    outs: Vec<OutRef>,
}

enum OutRef {
    Next(usize),
    SplitSecond(usize),
}

struct Compiler {
    program: Vec<Inst>,
}

impl Compiler {
    fn emit(&mut self, inst: Inst) -> Result<usize, RegexCompileError> {
        if self.program.len() >= MAX_REGEX_STATES {
            return Err(RegexCompileError);
        }
        let idx = self.program.len();
        self.program.push(inst);
        Ok(idx)
    }
    fn patch(&mut self, outs: Vec<OutRef>, target: usize) -> Result<(), RegexCompileError> {
        for out in outs {
            match out {
                OutRef::Next(i) => match &mut self.program[i] {
                    Inst::Char(_, next) => *next = target,
                    Inst::Jump(next) => *next = target,
                    Inst::AssertStart(next) => *next = target,
                    Inst::AssertEnd(next) => *next = target,
                    _ => return Err(RegexCompileError),
                },
                OutRef::SplitSecond(i) => match &mut self.program[i] {
                    Inst::Split(_, second) => *second = target,
                    _ => return Err(RegexCompileError),
                },
            }
        }
        Ok(())
    }
    fn compile(&mut self, ast: &Ast) -> Result<Fragment, RegexCompileError> {
        match ast {
            Ast::Empty => {
                let i = self.emit(Inst::Jump(usize::MAX))?;
                Ok(Fragment {
                    start: i,
                    outs: vec![OutRef::Next(i)],
                })
            }
            Ast::Class(class) => {
                let i = self.emit(Inst::Char(class.clone(), usize::MAX))?;
                Ok(Fragment {
                    start: i,
                    outs: vec![OutRef::Next(i)],
                })
            }
            Ast::Start => {
                let i = self.emit(Inst::AssertStart(usize::MAX))?;
                Ok(Fragment {
                    start: i,
                    outs: vec![OutRef::Next(i)],
                })
            }
            Ast::End => {
                let i = self.emit(Inst::AssertEnd(usize::MAX))?;
                Ok(Fragment {
                    start: i,
                    outs: vec![OutRef::Next(i)],
                })
            }
            Ast::Concat(items) => {
                let mut acc: Option<Fragment> = None;
                for item in items {
                    let next = self.compile(item)?;
                    match acc.take() {
                        None => acc = Some(next),
                        Some(prev) => {
                            self.patch(prev.outs, next.start)?;
                            acc = Some(Fragment {
                                start: prev.start,
                                outs: next.outs,
                            });
                        }
                    }
                }
                match acc {
                    Some(f) => Ok(f),
                    None => self.compile(&Ast::Empty),
                }
            }
            Ast::Alt(branches) => {
                let mut iter = branches.iter();
                let Some(first) = iter.next() else {
                    return Ok(Fragment {
                        start: 0,
                        outs: Vec::new(),
                    });
                };
                let mut acc = self.compile(first)?;
                for branch in iter {
                    let right = self.compile(branch)?;
                    let split = self.emit(Inst::Split(acc.start, right.start))?;
                    let mut outs = acc.outs;
                    outs.extend(right.outs);
                    acc = Fragment { start: split, outs };
                }
                Ok(acc)
            }
            Ast::Repeat { node, min, max } => self.compile_repeat(node, *min, *max),
        }
    }
    fn compile_repeat(
        &mut self,
        node: &Ast,
        min: u32,
        max: Option<u32>,
    ) -> Result<Fragment, RegexCompileError> {
        let mut acc: Option<Fragment> = None;
        for _ in 0..min {
            let copy = self.compile(node)?;
            append_fragment(self, &mut acc, copy)?;
        }
        match max {
            None => {
                let copy = self.compile(node)?;
                let split = self.emit(Inst::Split(copy.start, usize::MAX))?;
                self.patch(copy.outs, split)?;
                let star = Fragment {
                    start: split,
                    outs: vec![OutRef::SplitSecond(split)],
                };
                append_fragment(self, &mut acc, star)?;
            }
            Some(upper) => {
                for _ in min..upper {
                    let copy = self.compile(node)?;
                    let split = self.emit(Inst::Split(copy.start, usize::MAX))?;
                    let mut outs = copy.outs;
                    outs.push(OutRef::SplitSecond(split));
                    append_fragment(self, &mut acc, Fragment { start: split, outs })?;
                }
            }
        }
        match acc {
            Some(f) => Ok(f),
            None => self.compile(&Ast::Empty),
        }
    }
}

fn append_fragment(
    compiler: &mut Compiler,
    acc: &mut Option<Fragment>,
    next: Fragment,
) -> Result<(), RegexCompileError> {
    match acc.take() {
        None => *acc = Some(next),
        Some(prev) => {
            compiler.patch(prev.outs, next.start)?;
            *acc = Some(Fragment {
                start: prev.start,
                outs: next.outs,
            });
        }
    }
    Ok(())
}

/// Anchored, linear-time glob matching with only * (zero or more arbitrary
/// bytes) and ? (exactly one byte). Patterns are validated and lowercased by
/// the rule parser; hosts are normalized before matching.
pub(crate) fn wildcard_matches(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(si) = star {
            pi = si + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Validate the restricted wildcard pattern syntax (ASCII only, no controls or
/// whitespace, * and ? metacharacters; the domain characters are checked by
/// the rule parser).
pub(crate) fn valid_wildcard_pattern(pattern: &str) -> bool {
    !pattern.is_empty()
        && pattern.len() <= MAX_WILDCARD_LEN
        && pattern
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'*' | b'?'))
}
