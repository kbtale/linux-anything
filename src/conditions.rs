use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::{BitAnd, BitOr, Not},
};

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum State {
    #[default]
    Active,
    Disabled,
    Conditional,
}
use State::*;

impl Not for State {
    type Output = Self;
    fn not(self) -> Self {
        match self {
            Active => Disabled,
            Disabled => Active,
            Conditional => Conditional,
        }
    }
}
impl BitAnd for State {
    type Output = Self;
    fn bitand(self, other: Self) -> Self {
        match (self, other) {
            (Disabled, _) | (_, Disabled) => Disabled,
            (Active, Active) => Active,
            _ => Conditional,
        }
    }
}
impl BitOr for State {
    type Output = Self;
    fn bitor(self, other: Self) -> Self {
        !(!self & !other)
    }
}

#[derive(Debug, Default, Clone)]
pub struct MacroEnv {
    pub defines: BTreeMap<String, Option<String>>,
    pub undefs: BTreeSet<String>,
}

impl MacroEnv {
    pub fn from_flags(defines: &[String], undefs: &[String]) -> Self {
        let mut env = Self::default();
        for u in undefs {
            let name = u.trim();
            if !name.is_empty() {
                env.undefs.insert(name.to_string());
                env.defines.remove(name);
            }
        }
        for d in defines {
            let trimmed = d.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                let name = k.trim();
                if !name.is_empty() {
                    env.undefs.remove(name);
                    env.defines
                        .insert(name.to_string(), Some(v.trim().to_string()));
                }
            } else {
                env.undefs.remove(trimmed);
                env.defines.insert(trimmed.to_string(), Some("1".into()));
            }
        }
        env
    }

    pub fn merge(&mut self, other: &MacroEnv) {
        for u in &other.undefs {
            self.defines.remove(u);
            self.undefs.insert(u.clone());
        }
        for (k, v) in &other.defines {
            self.undefs.remove(k);
            self.defines.insert(k.clone(), v.clone());
        }
    }

    pub fn effective(&self, platform: &str) -> BTreeMap<String, Option<String>> {
        let mut map = BTreeMap::new();
        let builtins: &[&str] = match platform {
            "windows" => &["_WIN32", "WIN32", "WINDOWS"],
            "linux" => &["__linux__", "__linux", "LINUX", "__unix__"],
            "macos" => &["__APPLE__", "__MACH__", "MACOS", "__unix__"],
            _ => &[],
        };
        for &b in builtins {
            if !self.undefs.contains(b) {
                map.insert(b.to_string(), Some("1".into()));
            }
        }
        for (k, v) in &self.defines {
            if !self.undefs.contains(k) {
                map.insert(k.clone(), v.clone());
            }
        }
        map
    }

    pub fn get_int(&self, name: &str, platform: &str) -> Option<i64> {
        let map = self.effective(platform);
        let val = map.get(name)?.as_deref()?;
        parse_int(val)
    }
}

fn parse_int(raw: &str) -> Option<i64> {
    let s = raw.trim().trim_end_matches(['u', 'U', 'l', 'L']);
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else if let Some(neg) = s.strip_prefix('-') {
        neg.trim().parse::<i64>().ok().map(|v| -v)
    } else {
        s.parse::<i64>().ok()
    }
}

fn known_platform_macro(name: &str) -> Option<&'static str> {
    match name {
        "WINDOWS" | "_WIN32" | "WIN32" | "os(Windows)" => Some("windows"),
        "MACOS" | "__APPLE__" | "__MACH__" | "os(macOS)" => Some("macos"),
        "LINUX" | "__linux__" | "__linux" | "os(Linux)" => Some("linux"),
        _ => None,
    }
}

fn eval_int(
    s: &str,
    platform: &str,
    macros: &BTreeMap<String, Option<String>>,
    depth: usize,
) -> Option<i64> {
    if depth > 8 {
        return None;
    }
    let s = s.trim();
    if let Some(v) = parse_int(s) {
        return Some(v);
    }
    if let Some(inner) = s.strip_prefix('(').and_then(|v| v.strip_suffix(')')) {
        return eval_int(inner, platform, macros, depth + 1);
    }
    if let Some(val) = macros.get(s) {
        return match val.as_deref() {
            Some(raw) => eval_int(raw, platform, macros, depth + 1),
            None => Some(1),
        };
    }
    if let Some(os) = known_platform_macro(s) {
        return Some(i64::from(os == platform));
    }
    None
}

fn split_top_level<'a>(s: &'a str, op: &str) -> Option<(&'a str, &'a str)> {
    let mut depth = 0i32;
    let bytes = s.as_bytes();
    let op_bytes = op.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ if depth == 0 && s[i..].starts_with(op) => {
                if op.len() == 1
                    && (s[i..].starts_with("==")
                        || s[i..].starts_with("!=")
                        || s[i..].starts_with("<=")
                        || s[i..].starts_with(">="))
                {
                    i += 2;
                    continue;
                }
                if op == "<" && s[i..].starts_with("<=") {
                    i += 2;
                    continue;
                }
                if op == ">" && s[i..].starts_with(">=") {
                    i += 2;
                    continue;
                }
                let end = i + op_bytes.len();
                return Some((&s[..i], &s[end..]));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn is_wrapped_parens(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'(') || bytes.last() != Some(&b')') {
        return false;
    }
    let mut depth = 0i32;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 && i + 1 < bytes.len() {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

fn expr(
    s: &str,
    platform: &str,
    macros: &BTreeMap<String, Option<String>>,
    undefs: &BTreeSet<String>,
    strict: bool,
) -> State {
    let s = s.trim();
    if s.is_empty() {
        return Conditional;
    }
    if let Some((l, r)) = split_top_level(s, "||") {
        return expr(l, platform, macros, undefs, strict)
            | expr(r, platform, macros, undefs, strict);
    }
    if let Some((l, r)) = split_top_level(s, "&&") {
        return expr(l, platform, macros, undefs, strict)
            & expr(r, platform, macros, undefs, strict);
    }
    if is_wrapped_parens(s) {
        return expr(&s[1..s.len() - 1], platform, macros, undefs, strict);
    }
    if let Some(rest) = s.strip_prefix('!')
        && !rest.starts_with('=')
    {
        return !expr(rest, platform, macros, undefs, strict);
    }
    for op in ["==", "!=", "<=", ">=", "<", ">"] {
        if let Some((l, r)) = split_top_level(s, op) {
            let Some(lv) = eval_int(l, platform, macros, 0) else {
                return Conditional;
            };
            let Some(rv) = eval_int(r, platform, macros, 0) else {
                return Conditional;
            };
            let ok = match op {
                "==" => lv == rv,
                "!=" => lv != rv,
                "<=" => lv <= rv,
                ">=" => lv >= rv,
                "<" => lv < rv,
                ">" => lv > rv,
                _ => return Conditional,
            };
            return if ok { Active } else { Disabled };
        }
    }
    if let Some(inner) = s.strip_prefix("defined")
        && inner.starts_with([' ', '\t', '('])
    {
        let inner = inner.trim();
        let name = inner
            .strip_prefix('(')
            .and_then(|v| v.strip_suffix(')'))
            .unwrap_or(inner)
            .trim();
        return eval_defined(name, platform, macros, undefs, strict);
    }
    if s == "0" || s == "false" {
        return Disabled;
    }
    if s == "1" || s == "true" {
        return Active;
    }
    if let Some(v) = parse_int(s) {
        return if v != 0 { Active } else { Disabled };
    }
    if let Some(val) = macros.get(s) {
        return match val.as_deref().map(str::trim) {
            None | Some("") => Active,
            Some("0") | Some("false") => Disabled,
            Some("1") | Some("true") => Active,
            Some(raw) => match eval_int(raw, platform, macros, 1) {
                Some(v) => {
                    if v != 0 {
                        Active
                    } else {
                        Disabled
                    }
                }
                None => expr(raw, platform, macros, undefs, strict),
            },
        };
    }
    if undefs.contains(s) {
        return Disabled;
    }
    if let Some(os) = known_platform_macro(s) {
        return if os == platform { Active } else { Disabled };
    }
    if strict { Disabled } else { Conditional }
}

fn eval_defined(
    name: &str,
    platform: &str,
    macros: &BTreeMap<String, Option<String>>,
    undefs: &BTreeSet<String>,
    strict: bool,
) -> State {
    if macros.contains_key(name) {
        return Active;
    }
    if undefs.contains(name) {
        return Disabled;
    }
    if let Some(os) = known_platform_macro(name) {
        return if os == platform { Active } else { Disabled };
    }
    if strict { Disabled } else { Conditional }
}

pub fn states(text: &str, platform: &str, ignored: &[bool]) -> Vec<State> {
    states_inner(text, platform, ignored, &MacroEnv::default(), false)
}

pub fn states_with_macros(
    text: &str,
    platform: &str,
    ignored: &[bool],
    env: &MacroEnv,
) -> Vec<State> {
    states_inner(text, platform, ignored, env, false)
}

pub fn states_strict(text: &str, platform: &str, ignored: &[bool], env: &MacroEnv) -> Vec<State> {
    states_inner(text, platform, ignored, env, true)
}

fn states_inner(
    text: &str,
    platform: &str,
    ignored: &[bool],
    env: &MacroEnv,
    strict: bool,
) -> Vec<State> {
    let mut macros = env.effective(platform);
    let mut undefs = env.undefs.clone();
    let mut first = text
        .lines()
        .enumerate()
        .filter(|(i, s)| !ignored[*i] && !s.trim().is_empty() && !s.trim_start().starts_with("//"));
    let guard = match (first.next(), first.next()) {
        (Some((i, open)), Some((_, define)))
            if open.trim_start().starts_with("#ifndef ")
                && define.trim_start().starts_with("#define ")
                && open.split_whitespace().nth(1) == define.split_whitespace().nth(1) =>
        {
            Some(i)
        }
        _ => None,
    };
    let mut stack = Vec::new();
    let mut current = Active;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        out.push(current);
        if ignored[i] {
            continue;
        }
        let Some(body) = line.trim_start().strip_prefix('#') else {
            continue;
        };
        let body = body.trim_start().split("//").next().unwrap().trim();
        let end = body
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(body.len());
        let (cmd, condition) = body.split_at(end);
        let condition = condition.trim();
        let eval_cond = |cond: &str| {
            if cond.len() > 512 {
                Conditional
            } else {
                expr(cond, platform, &macros, &undefs, strict)
            }
        };
        match cmd {
            "define" if current == Active && guard != Some(i) => {
                let mut parts = condition.splitn(2, |c: char| c.is_whitespace());
                if let Some(name) = parts.next().filter(|s| !s.is_empty())
                    && !name.contains('(')
                {
                    let val = parts.next().map(|v| v.trim().to_string());
                    undefs.remove(name);
                    macros.insert(name.to_string(), val);
                }
            }
            "undef" if current == Active => {
                if let Some(name) = condition.split_whitespace().next() {
                    macros.remove(name);
                    undefs.insert(name.to_string());
                }
            }
            "ifdef" | "ifndef" => {
                let name = condition.split_whitespace().next().unwrap_or("");
                let cond = if guard == Some(i) {
                    Active
                } else {
                    let base = eval_defined(name, platform, &macros, &undefs, strict);
                    if cmd == "ifndef" { !base } else { base }
                };
                stack.push((current, !cond));
                current = current & cond;
            }
            "if" => {
                let cond = if guard == Some(i) {
                    Active
                } else {
                    eval_cond(condition)
                };
                stack.push((current, !cond));
                current = current & cond;
            }
            "else" | "elif" | "elseif" => {
                if let Some((parent, remaining)) = stack.last_mut() {
                    let cond = if cmd == "else" {
                        Active
                    } else {
                        eval_cond(condition)
                    };
                    current = *parent & *remaining & cond;
                    *remaining = *remaining & !cond;
                }
            }
            "endif" => current = stack.pop().map_or(Conditional, |p| p.0),
            _ => {}
        }
    }
    out
}
