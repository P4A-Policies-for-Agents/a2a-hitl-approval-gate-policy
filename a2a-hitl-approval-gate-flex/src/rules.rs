// Copyright 2026 Salesforce, Inc. All rights reserved.

//! Declarative rules: a plain-string path resolved against the request, an optional regex.

use crate::generated::config::Rules0Config;
use regex::{Regex, RegexBuilder};
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Allow,
    Escalate,
    Block,
}

#[derive(Clone, Debug, PartialEq)]
enum Seg {
    Key(String),
    Index(usize),
    Wildcard,
}

#[derive(Debug)]
pub struct CompiledRule {
    pub name: String,
    segs: Vec<Seg>,
    pattern: Option<Regex>,
    pub verdict: Severity,
}

/// Parse `a.b[0].c[*]` into segments. An empty path means "the whole root".
fn parse_path(path: &str) -> Result<Vec<Seg>, String> {
    let mut out = Vec::new();
    if path.trim().is_empty() {
        return Ok(out);
    }
    for part in path.split('.') {
        let mut rest = part;
        let name_end = rest.find('[').unwrap_or(rest.len());
        let name = &rest[..name_end];
        if !name.is_empty() {
            out.push(Seg::Key(name.to_string()));
        } else if name_end == rest.len() {
            return Err(format!("empty path segment in '{}'", path));
        }
        rest = &rest[name_end..];
        while !rest.is_empty() {
            if !rest.starts_with('[') {
                return Err(format!("malformed path '{}'", path));
            }
            let close = rest
                .find(']')
                .ok_or_else(|| format!("unclosed '[' in '{}'", path))?;
            let inner = &rest[1..close];
            if inner == "*" {
                out.push(Seg::Wildcard);
            } else {
                let idx: usize = inner
                    .parse()
                    .map_err(|_| format!("bad index '{}' in '{}'", inner, path))?;
                out.push(Seg::Index(idx));
            }
            rest = &rest[close + 1..];
        }
    }
    Ok(out)
}

fn resolve<'a>(root: &'a Value, segs: &[Seg]) -> Vec<&'a Value> {
    let mut current: Vec<&Value> = vec![root];
    for seg in segs {
        let mut next = Vec::new();
        for v in current {
            match seg {
                Seg::Key(k) => {
                    if let Some(c) = v.get(k.as_str()) {
                        next.push(c);
                    }
                }
                Seg::Index(i) => {
                    if let Some(c) = v.get(*i) {
                        next.push(c);
                    }
                }
                Seg::Wildcard => match v {
                    Value::Array(a) => next.extend(a.iter()),
                    Value::Object(o) => next.extend(o.values()),
                    _ => {}
                },
            }
        }
        current = next;
    }
    current
}

pub fn parse_severity(s: &str) -> Result<Severity, String> {
    match s {
        "allow" => Ok(Severity::Allow),
        "escalate" => Ok(Severity::Escalate),
        "block" => Ok(Severity::Block),
        other => Err(format!("unknown verdict '{}'", other)),
    }
}

pub fn compile(rules: &[Rules0Config]) -> Result<Vec<CompiledRule>, String> {
    rules
        .iter()
        .map(|r| {
            let verdict =
                parse_severity(&r.verdict).map_err(|e| format!("rule '{}': {}", r.name, e))?;
            if verdict == Severity::Allow {
                return Err(format!(
                    "rule '{}': verdict must be escalate or block",
                    r.name
                ));
            }
            let segs = parse_path(r.path.as_deref().unwrap_or(""))
                .map_err(|e| format!("rule '{}': {}", r.name, e))?;
            let pattern = match r.pattern.as_deref().filter(|p| !p.is_empty()) {
                Some(p) => Some(
                    RegexBuilder::new(p)
                        .size_limit(1 << 20)
                        .build()
                        .map_err(|e| format!("rule '{}': invalid pattern: {}", r.name, e))?,
                ),
                None => None,
            };
            Ok(CompiledRule {
                name: r.name.clone(),
                segs,
                pattern,
                verdict,
            })
        })
        .collect()
}

fn value_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// A rule matches when ANY resolved value matches the pattern; with no pattern it matches when
/// at least one value exists.
fn matches(rule: &CompiledRule, root: &Value) -> bool {
    let values = resolve(root, &rule.segs);
    match &rule.pattern {
        None => !values.is_empty(),
        Some(re) => values.iter().any(|v| re.is_match(&value_text(v))),
    }
}

/// Evaluate all rules; returns the highest severity and the names of every matched rule.
pub fn evaluate(rules: &[CompiledRule], root: &Value) -> (Severity, Vec<String>) {
    let mut sev = Severity::Allow;
    let mut names = Vec::new();
    for r in rules {
        if matches(r, root) {
            names.push(r.name.clone());
            if r.verdict > sev {
                sev = r.verdict;
            }
        }
    }
    (sev, names)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rule(name: &str, path: &str, pattern: Option<&str>, verdict: &str) -> Rules0Config {
        Rules0Config {
            name: name.into(),
            path: Some(path.into()),
            pattern: pattern.map(String::from),
            verdict: verdict.into(),
        }
    }

    #[test]
    fn wildcard_and_pattern() {
        let rules = compile(&[rule(
            "rm",
            "message.parts[*].text",
            Some("(?i)rm -rf|drop table"),
            "block",
        )])
        .unwrap();
        let req = json!({"message":{"parts":[{"text":"hi"},{"text":"please DROP TABLE users"}]}});
        let (sev, names) = evaluate(&rules, &req);
        assert_eq!(sev, Severity::Block);
        assert_eq!(names, vec!["rm"]);
        let ok = json!({"message":{"parts":[{"text":"hello"}]}});
        assert_eq!(evaluate(&rules, &ok).0, Severity::Allow);
    }

    #[test]
    fn existence_rule_and_empty_path() {
        let rules = compile(&[
            rule("has-meta", "metadata.dangerous", None, "escalate"),
            rule("whole", "", Some("secret"), "escalate"),
        ])
        .unwrap();
        assert_eq!(
            evaluate(&rules, &json!({"metadata":{"dangerous":false}})).1,
            vec!["has-meta"]
        );
        assert_eq!(evaluate(&rules, &json!({"a":"my secret"})).1, vec!["whole"]);
    }

    #[test]
    fn index_paths_and_errors() {
        let rules = compile(&[rule("first", "a[0].b", Some("^x$"), "escalate")]).unwrap();
        assert_eq!(
            evaluate(&rules, &json!({"a":[{"b":"x"}]})).0,
            Severity::Escalate
        );
        assert_eq!(evaluate(&rules, &json!({"a":[]})).0, Severity::Allow);
        assert!(compile(&[rule("bad", "a[", None, "block")]).is_err());
        assert!(compile(&[rule("bad", "a", Some("("), "block")]).is_err());
        assert!(compile(&[rule("bad", "a", None, "allow")]).is_err());
    }
}
