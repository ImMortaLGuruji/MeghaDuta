//! Sandboxed Sieve filtering engine (RFC 5228) and Vacation responder (RFC 5230).
//!
//! Enforces strict anti-DoS and anti-loop guardrails:
//! - Script size ceiling: [`MAX_SIEVE_SCRIPT_BYTES`] (16 KiB).
//! - Nesting depth ceiling: [`MAX_SIEVE_DEPTH`] (8).
//! - Rule count ceiling: [`MAX_SIEVE_RULES`] (64).
//! - Redirect ceiling: [`MAX_SIEVE_REDIRECTS`] (3).
//! - Mandatory RFC 5230 / RFC 3834 loop suppression for `vacation` replies
//!   (`Auto-Submitted`, `Precedence: bulk|list|junk`, `List-Id`, null sender `<>`).

use std::collections::HashMap;
use std::sync::Mutex;

use crate::auth_processors::extract_header;
use crate::{EmailAddress, Mail, ReversePath};

/// Maximum Sieve script size in bytes.
pub const MAX_SIEVE_SCRIPT_BYTES: usize = 16_384;
/// Maximum `if`/`allof`/`anyof`/`not` nesting depth.
pub const MAX_SIEVE_DEPTH: usize = 8;
/// Maximum number of conditional rules in a single script.
pub const MAX_SIEVE_RULES: usize = 64;
/// Maximum `redirect` actions emitted for a single message.
pub const MAX_SIEVE_REDIRECTS: usize = 3;

/// Match mode for Sieve string comparisons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SieveMatch {
    /// Exact case-insensitive match (`:is`).
    Is,
    /// Substring case-insensitive match (`:contains`).
    Contains,
    /// Simple `*`/`?` glob match (`:matches`).
    Matches,
}

/// Address sub-part selector for Sieve `address` tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SieveAddressPart {
    /// Entire `local@domain` address (`:all`).
    All,
    /// Local-part before `@` (`:localpart`).
    LocalPart,
    /// Domain after `@` (`:domain`).
    Domain,
}

/// Sieve boolean test AST node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SieveTest {
    /// Always matches.
    True,
    /// Never matches.
    False,
    /// Logical negation.
    Not(Box<SieveTest>),
    /// Logical conjunction.
    AllOf(Vec<SieveTest>),
    /// Logical disjunction.
    AnyOf(Vec<SieveTest>),
    /// True if all named headers exist.
    Exists(Vec<String>),
    /// True if message byte size is strictly greater than threshold.
    SizeOver(usize),
    /// True if message byte size is strictly less than threshold.
    SizeUnder(usize),
    /// Tests an RFC 5322 header value against a pattern.
    Header {
        /// Comparison operator.
        mode: SieveMatch,
        /// Header name.
        name: String,
        /// Match pattern.
        value: String,
    },
    /// Tests an email address header part against a pattern.
    Address {
        /// Address component (`:all`, `:localpart`, `:domain`).
        part: SieveAddressPart,
        /// Comparison operator.
        mode: SieveMatch,
        /// Header name (e.g., `"From"`).
        header: String,
        /// Match pattern.
        value: String,
    },
}

/// Single Sieve action emitted by rule evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SieveAction {
    /// Implicit/explicit keep in `INBOX`.
    Keep,
    /// Silently drop the message.
    Discard,
    /// Deliver into target folder.
    FileInto(String),
    /// Forward to target address (bounded by [`MAX_SIEVE_REDIRECTS`]).
    Redirect(String),
    /// Reject with reason string.
    Reject(String),
    /// Halt further rule evaluation.
    Stop,
    /// RFC 5230 auto-reply vacation action.
    Vacation {
        /// Minimum days between replies to the same sender.
        days: u32,
        /// Optional reply subject.
        subject: Option<String>,
        /// Plain-text response body.
        body: String,
    },
}

/// Parsed Sieve conditional block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SieveRule {
    /// Condition test.
    pub test: SieveTest,
    /// Actions executed when `test` evaluates to `true`.
    pub actions: Vec<SieveAction>,
}

/// Compiled sandboxed Sieve script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SieveScript {
    /// Required capability names declared via `require [...]`.
    pub required: Vec<String>,
    /// Ordered rule chain (supports `if`/`elsif`/`else` blocks as sequential rules with stop flags).
    pub chains: Vec<Vec<SieveRule>>,
}

/// Outcome of evaluating a [`SieveScript`] against a [`Mail`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SieveEvaluation {
    /// Whether the message should be filed into `INBOX` (implicit keep if no action overrides it).
    pub keep: bool,
    /// Whether the message should be discarded.
    pub discard: bool,
    /// Target folders from `fileinto` actions.
    pub file_into: Vec<String>,
    /// Forwarding addresses from `redirect` actions (capped at [`MAX_SIEVE_REDIRECTS`]).
    pub redirects: Vec<String>,
    /// Optional rejection message.
    pub reject: Option<String>,
    /// Optional vacation reply `(sender_to_reply, subject, body, days)`.
    pub vacation_reply: Option<(String, String, String, u32)>,
}

/// Extensions accepted by `require`.
const SUPPORTED: [&str; 4] = [
    "fileinto",
    "reject",
    "vacation",
    "comparator-i;ascii-casemap",
];

/// One sent vacation reply: `(owner, sender, unix_seconds)`.
pub type VacationRecord = (String, String, i64);

/// In-memory deduplication tracker for RFC 5230 `vacation` replies.
#[derive(Default)]
pub struct VacationTracker {
    sent: Mutex<HashMap<(String, String), i64>>,
}

impl VacationTracker {
    /// Creates an empty [`VacationTracker`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns every recorded reply, so the caller can persist them.
    #[must_use]
    pub fn snapshot(&self) -> Vec<VacationRecord> {
        let guard = self
            .sent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .iter()
            .map(|((owner, sender), at)| (owner.clone(), sender.clone(), *at))
            .collect()
    }

    /// Reloads records previously returned by [`Self::snapshot`].
    pub fn restore(&self, records: impl IntoIterator<Item = VacationRecord>) {
        let mut guard = self
            .sent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.extend(records.into_iter().map(|(o, s, at)| ((o, s), at)));
    }

    /// Returns `true` and records the send timestamp if a vacation reply should be emitted.
    pub fn should_send(&self, owner: &str, sender: &str, days: u32, now_unix: i64) -> bool {
        let min_gap = i64::from(days.max(1)).saturating_mul(86_400);
        let key = (owner.to_ascii_lowercase(), sender.to_ascii_lowercase());
        let mut guard = self
            .sent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(&last) = guard.get(&key) {
            if now_unix.saturating_sub(last) < min_gap {
                return false;
            }
        }
        guard.insert(key, now_unix);
        true
    }
}

/// Returns `true` if RFC 5230 / RFC 3834 loop-prevention headers suppress an automated vacation reply.
#[must_use]
pub fn is_auto_reply_suppressed(mail: &Mail) -> bool {
    if matches!(mail.envelope.reverse_path, ReversePath::Null) {
        return true;
    }
    let raw = mail.message.as_slice();
    if let Some(auto_sub) = extract_header(raw, "Auto-Submitted") {
        if !auto_sub.trim().eq_ignore_ascii_case("no") {
            return true;
        }
    }
    if let Some(prec) = extract_header(raw, "Precedence") {
        let p = prec.trim().to_ascii_lowercase();
        if matches!(p.as_str(), "bulk" | "list" | "junk") {
            return true;
        }
    }
    extract_header(raw, "List-Id").is_some()
}

/// Parses a sandboxed Sieve script string into a [`SieveScript`].
///
/// # Errors
///
/// Returns a descriptive error string if the script exceeds sandbox ceilings or has invalid syntax.
pub fn parse_sieve(script: &str) -> Result<SieveScript, String> {
    if script.len() > MAX_SIEVE_SCRIPT_BYTES {
        return Err(format!(
            "Sieve script exceeds {MAX_SIEVE_SCRIPT_BYTES} byte limit"
        ));
    }
    let tokens = tokenize(script)?;
    let mut pos = 0usize;
    let mut required = Vec::new();
    let mut chains = Vec::new();
    let mut rule_count = 0usize;

    while pos < tokens.len() {
        let kw = tokens[pos].to_ascii_lowercase();
        match kw.as_str() {
            "require" => {
                pos += 1;
                let list = parse_string_list(&tokens, &mut pos)?;
                expect_tok(&tokens, &mut pos, ";")?;
                // RFC 5228 3.2: a script requiring an unsupported extension must not run.
                if let Some(ext) = list.iter().find(|e| !SUPPORTED.contains(&e.as_str())) {
                    return Err(format!("unsupported Sieve extension '{ext}'"));
                }
                required.extend(list);
            }
            "if" => {
                let mut chain = Vec::new();
                pos += 1;
                let test = parse_test(&tokens, &mut pos, 0)?;
                let actions = parse_action_block(&tokens, &mut pos)?;
                rule_count += 1;
                if rule_count > MAX_SIEVE_RULES {
                    return Err("Sieve rule limit exceeded".to_string());
                }
                chain.push(SieveRule { test, actions });

                while pos < tokens.len() {
                    let next = tokens[pos].to_ascii_lowercase();
                    if next == "elsif" {
                        pos += 1;
                        let t = parse_test(&tokens, &mut pos, 0)?;
                        let a = parse_action_block(&tokens, &mut pos)?;
                        rule_count += 1;
                        if rule_count > MAX_SIEVE_RULES {
                            return Err("Sieve rule limit exceeded".to_string());
                        }
                        chain.push(SieveRule {
                            test: t,
                            actions: a,
                        });
                    } else if next == "else" {
                        pos += 1;
                        let a = parse_action_block(&tokens, &mut pos)?;
                        rule_count += 1;
                        if rule_count > MAX_SIEVE_RULES {
                            return Err("Sieve rule limit exceeded".to_string());
                        }
                        chain.push(SieveRule {
                            test: SieveTest::True,
                            actions: a,
                        });
                        break;
                    } else {
                        break;
                    }
                }
                chains.push(chain);
            }
            "keep" | "discard" | "stop" | "fileinto" | "redirect" | "reject" | "vacation" => {
                let act = parse_single_action(&tokens, &mut pos)?;
                expect_tok(&tokens, &mut pos, ";")?;
                rule_count += 1;
                if rule_count > MAX_SIEVE_RULES {
                    return Err("Sieve rule limit exceeded".to_string());
                }
                chains.push(vec![SieveRule {
                    test: SieveTest::True,
                    actions: vec![act],
                }]);
            }
            other => {
                return Err(format!("unexpected top-level Sieve keyword '{other}'"));
            }
        }
    }

    Ok(SieveScript { required, chains })
}

impl SieveScript {
    /// Evaluates this compiled script against `mail` for mailbox owner `owner`.
    #[must_use]
    pub fn evaluate(
        &self,
        mail: &Mail,
        owner: &str,
        vacation_tracker: Option<&VacationTracker>,
        now_unix: i64,
    ) -> SieveEvaluation {
        let mut eval = SieveEvaluation {
            keep: true,
            discard: false,
            file_into: Vec::new(),
            redirects: Vec::new(),
            reject: None,
            vacation_reply: None,
        };
        let mut implicit_keep = true;
        let mut explicit_keep = false;
        let mut stopped = false;

        for chain in &self.chains {
            if stopped {
                break;
            }
            for rule in chain {
                if eval_test(&rule.test, mail) {
                    for action in &rule.actions {
                        match action {
                            SieveAction::Keep => {
                                explicit_keep = true;
                                eval.discard = false;
                            }
                            SieveAction::Discard => {
                                implicit_keep = false;
                                explicit_keep = false;
                                eval.discard = true;
                                eval.file_into.clear();
                                eval.redirects.clear();
                            }
                            SieveAction::FileInto(folder) => {
                                implicit_keep = false;
                                eval.discard = false;
                                if !eval.file_into.contains(folder) {
                                    eval.file_into.push(folder.clone());
                                }
                            }
                            SieveAction::Redirect(addr) => {
                                implicit_keep = false;
                                eval.discard = false;
                                if eval.redirects.len() < MAX_SIEVE_REDIRECTS {
                                    eval.redirects.push(addr.clone());
                                }
                            }
                            SieveAction::Reject(reason) => {
                                implicit_keep = false;
                                explicit_keep = false;
                                eval.reject = Some(reason.clone());
                                eval.file_into.clear();
                                eval.redirects.clear();
                            }
                            SieveAction::Stop => {
                                stopped = true;
                                break;
                            }
                            SieveAction::Vacation {
                                days,
                                subject,
                                body,
                            } => {
                                if !is_auto_reply_suppressed(mail) {
                                    if let ReversePath::Address(ref sender) =
                                        mail.envelope.reverse_path
                                    {
                                        let sender_str = sender.to_string();
                                        let allowed = vacation_tracker.is_none_or(|tr| {
                                            tr.should_send(owner, &sender_str, *days, now_unix)
                                        });
                                        if allowed {
                                            let subj = subject.clone().unwrap_or_else(|| {
                                                "Auto: Out of Office".to_string()
                                            });
                                            eval.vacation_reply =
                                                Some((sender_str, subj, body.clone(), *days));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    break; // First matching branch in an if/elsif/else chain wins.
                }
            }
        }

        eval.keep = explicit_keep || implicit_keep;
        if eval.reject.is_some() {
            eval.keep = false;
            eval.discard = false;
        }
        eval
    }
}

fn eval_test(test: &SieveTest, mail: &Mail) -> bool {
    let raw = mail.message.as_slice();
    match test {
        SieveTest::True => true,
        SieveTest::False => false,
        SieveTest::Not(inner) => !eval_test(inner, mail),
        SieveTest::AllOf(list) => list.iter().all(|t| eval_test(t, mail)),
        SieveTest::AnyOf(list) => list.iter().any(|t| eval_test(t, mail)),
        SieveTest::Exists(names) => names.iter().all(|n| extract_header(raw, n).is_some()),
        SieveTest::SizeOver(limit) => mail.message.size_bytes() > *limit,
        SieveTest::SizeUnder(limit) => mail.message.size_bytes() < *limit,
        SieveTest::Header { mode, name, value } => {
            extract_header(raw, name).is_some_and(|hv| str_match(*mode, &hv, value))
        }
        SieveTest::Address {
            part,
            mode,
            header,
            value,
        } => {
            let Some(hv) = extract_header(raw, header) else {
                return false;
            };
            let addr_str = if let Some((_, rest)) = hv.split_once('<') {
                rest.split('>').next().unwrap_or("").trim()
            } else {
                hv.trim()
            };
            let Ok(addr) = EmailAddress::parse(addr_str) else {
                return false;
            };
            let hay = match part {
                SieveAddressPart::All => addr.to_string(),
                SieveAddressPart::LocalPart => addr.local_part().to_string(),
                SieveAddressPart::Domain => addr.domain().to_string(),
            };
            str_match(*mode, &hay, value)
        }
    }
}

fn str_match(mode: SieveMatch, hay: &str, needle: &str) -> bool {
    let h = hay.to_ascii_lowercase();
    let n = needle.to_ascii_lowercase();
    match mode {
        SieveMatch::Is => h == n,
        SieveMatch::Contains => h.contains(&n),
        SieveMatch::Matches => {
            let p: Vec<char> = n.chars().collect();
            let t: Vec<char> = h.chars().collect();
            glob_match(&p, &t)
        }
    }
}

fn glob_match(p: &[char], t: &[char]) -> bool {
    match (p.first(), t.first()) {
        (None, None) => true,
        (Some('*'), _) => glob_match(&p[1..], t) || (!t.is_empty() && glob_match(p, &t[1..])),
        (Some('?'), Some(_)) => glob_match(&p[1..], &t[1..]),
        (Some(pc), Some(tc)) if pc == tc => glob_match(&p[1..], &t[1..]),
        _ => false,
    }
}

fn parse_test(tokens: &[String], pos: &mut usize, depth: usize) -> Result<SieveTest, String> {
    if depth > MAX_SIEVE_DEPTH {
        return Err("Sieve nesting depth exceeded".to_string());
    }
    let kw = next_tok(tokens, pos)?.to_ascii_lowercase();
    match kw.as_str() {
        "true" => Ok(SieveTest::True),
        "false" => Ok(SieveTest::False),
        "not" => Ok(SieveTest::Not(Box::new(parse_test(
            tokens,
            pos,
            depth + 1,
        )?))),
        "allof" => Ok(SieveTest::AllOf(parse_test_list(tokens, pos, depth + 1)?)),
        "anyof" => Ok(SieveTest::AnyOf(parse_test_list(tokens, pos, depth + 1)?)),
        "exists" => Ok(SieveTest::Exists(parse_string_list(tokens, pos)?)),
        "size" => {
            let cmp = next_tok(tokens, pos)?.to_ascii_lowercase();
            let num_str = next_tok(tokens, pos)?;
            let bytes = parse_size_literal(&num_str)?;
            match cmp.as_str() {
                ":over" => Ok(SieveTest::SizeOver(bytes)),
                ":under" => Ok(SieveTest::SizeUnder(bytes)),
                other => Err(format!("invalid size comparator '{other}'")),
            }
        }
        "header" => {
            let mut mode = SieveMatch::Is;
            while tokens.get(*pos).is_some_and(|t| t.starts_with(':')) {
                mode = parse_match_tag(&next_tok(tokens, pos)?)?;
            }
            let name = next_tok(tokens, pos)?;
            let value = next_tok(tokens, pos)?;
            Ok(SieveTest::Header { mode, name, value })
        }
        "address" => {
            let mut part = SieveAddressPart::All;
            let mut mode = SieveMatch::Is;
            while tokens.get(*pos).is_some_and(|t| t.starts_with(':')) {
                let tag = next_tok(tokens, pos)?.to_ascii_lowercase();
                match tag.as_str() {
                    ":all" => part = SieveAddressPart::All,
                    ":localpart" => part = SieveAddressPart::LocalPart,
                    ":domain" => part = SieveAddressPart::Domain,
                    other => mode = parse_match_tag(other)?,
                }
            }
            let header = next_tok(tokens, pos)?;
            let value = next_tok(tokens, pos)?;
            Ok(SieveTest::Address {
                part,
                mode,
                header,
                value,
            })
        }
        other => Err(format!("unsupported Sieve test '{other}'")),
    }
}

fn parse_match_tag(tag: &str) -> Result<SieveMatch, String> {
    match tag.to_ascii_lowercase().as_str() {
        ":is" => Ok(SieveMatch::Is),
        ":contains" => Ok(SieveMatch::Contains),
        ":matches" => Ok(SieveMatch::Matches),
        other => Err(format!("unsupported Sieve match tag '{other}'")),
    }
}

fn parse_test_list(
    tokens: &[String],
    pos: &mut usize,
    depth: usize,
) -> Result<Vec<SieveTest>, String> {
    expect_tok(tokens, pos, "(")?;
    let mut out = Vec::new();
    while tokens.get(*pos).is_some_and(|t| t != ")") {
        out.push(parse_test(tokens, pos, depth)?);
        if tokens.get(*pos).is_some_and(|t| t == ",") {
            *pos += 1;
        }
    }
    expect_tok(tokens, pos, ")")?;
    Ok(out)
}

fn parse_string_list(tokens: &[String], pos: &mut usize) -> Result<Vec<String>, String> {
    if tokens.get(*pos).is_some_and(|t| t == "[") {
        *pos += 1;
        let mut out = Vec::new();
        while tokens.get(*pos).is_some_and(|t| t != "]") {
            out.push(next_tok(tokens, pos)?);
            if tokens.get(*pos).is_some_and(|t| t == ",") {
                *pos += 1;
            }
        }
        expect_tok(tokens, pos, "]")?;
        Ok(out)
    } else {
        Ok(vec![next_tok(tokens, pos)?])
    }
}

fn parse_action_block(tokens: &[String], pos: &mut usize) -> Result<Vec<SieveAction>, String> {
    expect_tok(tokens, pos, "{")?;
    let mut actions = Vec::new();
    while tokens.get(*pos).is_some_and(|t| t != "}") {
        let act = parse_single_action(tokens, pos)?;
        expect_tok(tokens, pos, ";")?;
        actions.push(act);
    }
    expect_tok(tokens, pos, "}")?;
    Ok(actions)
}

fn parse_single_action(tokens: &[String], pos: &mut usize) -> Result<SieveAction, String> {
    let kw = next_tok(tokens, pos)?.to_ascii_lowercase();
    match kw.as_str() {
        "keep" => Ok(SieveAction::Keep),
        "discard" => Ok(SieveAction::Discard),
        "stop" => Ok(SieveAction::Stop),
        "fileinto" => Ok(SieveAction::FileInto(next_tok(tokens, pos)?)),
        "redirect" => Ok(SieveAction::Redirect(next_tok(tokens, pos)?)),
        "reject" => Ok(SieveAction::Reject(next_tok(tokens, pos)?)),
        "vacation" => {
            let mut days = 7u32;
            let mut subject = None;
            while tokens.get(*pos).is_some_and(|t| t.starts_with(':')) {
                let tag = next_tok(tokens, pos)?.to_ascii_lowercase();
                match tag.as_str() {
                    ":days" => {
                        days = next_tok(tokens, pos)?
                            .parse::<u32>()
                            .map_err(|_| "invalid :days value".to_string())?;
                    }
                    ":subject" => subject = Some(next_tok(tokens, pos)?),
                    other => return Err(format!("unsupported vacation tag '{other}'")),
                }
            }
            let body = next_tok(tokens, pos)?;
            Ok(SieveAction::Vacation {
                days,
                subject,
                body,
            })
        }
        other => Err(format!("unsupported Sieve action '{other}'")),
    }
}

fn parse_size_literal(raw: &str) -> Result<usize, String> {
    let upper = raw.to_ascii_uppercase();
    if let Some(n) = upper.strip_suffix('K') {
        n.parse::<usize>()
            .map(|v| v.saturating_mul(1024))
            .map_err(|_| format!("invalid size '{raw}'"))
    } else if let Some(n) = upper.strip_suffix('M') {
        n.parse::<usize>()
            .map(|v| v.saturating_mul(1024 * 1024))
            .map_err(|_| format!("invalid size '{raw}'"))
    } else {
        upper
            .parse::<usize>()
            .map_err(|_| format!("invalid size '{raw}'"))
    }
}

fn next_tok(tokens: &[String], pos: &mut usize) -> Result<String, String> {
    let tok = tokens
        .get(*pos)
        .ok_or_else(|| "unexpected end of Sieve script".to_string())?;
    *pos += 1;
    Ok(tok.clone())
}

fn expect_tok(tokens: &[String], pos: &mut usize, expected: &str) -> Result<(), String> {
    let got = next_tok(tokens, pos)?;
    if got == expected {
        Ok(())
    } else {
        Err(format!("expected '{expected}', found '{got}'"))
    }
}

fn tokenize(script: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut chars = script.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_ascii_whitespace() {
            chars.next();
        } else if ch == '#' {
            for c in chars.by_ref() {
                if c == '\n' {
                    break;
                }
            }
        } else if matches!(ch, '{' | '}' | '(' | ')' | '[' | ']' | ',' | ';') {
            chars.next();
            tokens.push(ch.to_string());
        } else if ch == '"' {
            chars.next();
            let mut s = String::new();
            let mut closed = false;
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(esc) = chars.next() {
                        s.push(esc);
                    }
                } else if c == '"' {
                    closed = true;
                    break;
                } else {
                    s.push(c);
                }
            }
            if !closed {
                return Err("unterminated string in Sieve script".to_string());
            }
            tokens.push(s);
        } else {
            let mut s = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_ascii_whitespace()
                    || matches!(c, '{' | '}' | '(' | ')' | '[' | ']' | ',' | ';' | '#')
                {
                    break;
                }
                s.push(c);
                chars.next();
            }
            tokens.push(s);
        }
    }
    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Envelope, ForwardPath, Hostname, Message};
    use bytes::Bytes;

    fn sample_mail(from_env: ReversePath, raw: &'static [u8]) -> Result<Mail, crate::DomainError> {
        let env = Envelope::new(
            from_env,
            vec![ForwardPath::new(EmailAddress::parse("alice@local.test")?)],
            Hostname::parse("mx.example.org")?,
            100,
        )?;
        Ok(Mail::new(env, Message::from_bytes(Bytes::from_static(raw))))
    }

    #[test]
    fn sieve_filters_files_and_suppresses_vacation_loops() -> Result<(), Box<dyn std::error::Error>>
    {
        let script = parse_sieve(
            r#"
            require ["fileinto", "vacation"];
            if allof (address :domain :is "From" "lists.example.org", header :contains "Subject" "Rust") {
                fileinto "Rust-Lists";
                stop;
            } elsif size :over 1K {
                fileinto "Large";
            } else {
                vacation :days 7 :subject "Away" "I am traveling.";
            }
            "#,
        )?;

        let m_list = sample_mail(
            ReversePath::Address(EmailAddress::parse("bot@lists.example.org")?),
            b"From: bot@lists.example.org\r\nSubject: [Rust] Weekly\r\n\r\nhi",
        )?;
        let e1 = script.evaluate(&m_list, "alice", None, 1_000);
        assert_eq!(e1.file_into, vec!["Rust-Lists"]);

        // Auto-Submitted suppresses vacation reply
        let m_auto = sample_mail(
            ReversePath::Address(EmailAddress::parse("friend@example.net")?),
            b"From: friend@example.net\r\nAuto-Submitted: auto-replied\r\nSubject: Hi\r\n\r\nhi",
        )?;
        assert!(script
            .evaluate(&m_auto, "alice", None, 1_000)
            .vacation_reply
            .is_none());

        // Normal human email gets vacation reply once, then deduplicated within 7 days
        let m_human = sample_mail(
            ReversePath::Address(EmailAddress::parse("friend@example.net")?),
            b"From: friend@example.net\r\nSubject: Question\r\n\r\nhi",
        )?;
        let tracker = VacationTracker::new();
        assert!(script
            .evaluate(&m_human, "alice", Some(&tracker), 1_000)
            .vacation_reply
            .is_some());
        assert!(script
            .evaluate(&m_human, "alice", Some(&tracker), 2_000)
            .vacation_reply
            .is_none());
        assert!(script
            .evaluate(&m_human, "alice", Some(&tracker), 1_000 + 8 * 86_400)
            .vacation_reply
            .is_some());

        // Oversized script rejected
        assert!(parse_sieve(&" ".repeat(MAX_SIEVE_SCRIPT_BYTES + 1)).is_err());
        Ok(())
    }

    #[test]
    fn sieve_top_level_redirect_keep_fileinto_and_reject_semantics(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let m = sample_mail(
            ReversePath::Address(EmailAddress::parse("sender@example.net")?),
            b"From: sender@example.net\r\nSubject: Hello\r\n\r\nbody",
        )?;

        // Top-level fileinto is valid and cancels implicit keep.
        let s_top_file = parse_sieve("require \"fileinto\"; fileinto \"Archive\";")?;
        let ev_file = s_top_file.evaluate(&m, "alice", None, 1_000);
        assert!(!ev_file.keep);
        assert_eq!(ev_file.file_into, vec!["Archive"]);

        // Top-level vacation is valid and preserves implicit keep.
        let s_top_vac = parse_sieve("require \"vacation\"; vacation :days 3 \"OOO\";")?;
        let ev_vac = s_top_vac.evaluate(&m, "alice", None, 1_000);
        assert!(ev_vac.keep);
        assert!(ev_vac.vacation_reply.is_some());

        // Redirect alone cancels implicit keep.
        let s_redir = parse_sieve("redirect \"backup@example.org\";")?;
        let ev_redir = s_redir.evaluate(&m, "alice", None, 1_000);
        assert!(!ev_redir.keep);
        assert_eq!(ev_redir.redirects, vec!["backup@example.org"]);

        // Explicit keep + fileinto retains BOTH INBOX and folder.
        let s_keep_file = parse_sieve("if true { keep; fileinto \"CopyFolder\"; }")?;
        let ev_kf = s_keep_file.evaluate(&m, "alice", None, 1_000);
        assert!(ev_kf.keep);
        assert_eq!(ev_kf.file_into, vec!["CopyFolder"]);

        // Reject clears keep, fileinto, and redirects.
        let s_rej = parse_sieve(
            "if true { fileinto \"X\"; redirect \"a@b.test\"; reject \"No thanks\"; }",
        )?;
        let ev_rej = s_rej.evaluate(&m, "alice", None, 1_000);
        assert!(!ev_rej.keep);
        assert!(ev_rej.file_into.is_empty());
        assert!(ev_rej.redirects.is_empty());
        assert_eq!(ev_rej.reject.as_deref(), Some("No thanks"));

        // Redirect cap enforced at MAX_SIEVE_REDIRECTS.
        let s_cap = parse_sieve(
            "redirect \"a@x.test\"; redirect \"b@x.test\"; redirect \"c@x.test\"; redirect \"d@x.test\";",
        )?;
        assert_eq!(
            s_cap.evaluate(&m, "alice", None, 1_000).redirects.len(),
            MAX_SIEVE_REDIRECTS
        );

        // Precedence: bulk, List-Id, and null sender suppress vacation replies.
        let m_bulk = sample_mail(
            ReversePath::Address(EmailAddress::parse("sender@example.net")?),
            b"From: sender@example.net\r\nPrecedence: bulk\r\n\r\nhi",
        )?;
        assert!(s_top_vac
            .evaluate(&m_bulk, "alice", None, 1_000)
            .vacation_reply
            .is_none());
        let m_list = sample_mail(
            ReversePath::Address(EmailAddress::parse("sender@example.net")?),
            b"From: sender@example.net\r\nList-Id: <dev.example.net>\r\n\r\nhi",
        )?;
        assert!(s_top_vac
            .evaluate(&m_list, "alice", None, 1_000)
            .vacation_reply
            .is_none());
        let m_null = sample_mail(ReversePath::Null, b"From: <>\r\n\r\nbounce")?;
        assert!(s_top_vac
            .evaluate(&m_null, "alice", None, 1_000)
            .vacation_reply
            .is_none());

        // Deep nesting rejected.
        let mut deep = String::new();
        for _ in 0..=MAX_SIEVE_DEPTH + 1 {
            deep.push_str("if not ");
        }
        deep.push_str("true { keep; }");
        assert!(parse_sieve(&deep).is_err());

        Ok(())
    }

    #[test]
    fn unsupported_require_is_rejected() {
        assert!(parse_sieve("require [\"no-such-extension\"]; discard;").is_err());
    }
}
