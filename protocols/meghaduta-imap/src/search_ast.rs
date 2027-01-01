//! Recursive-descent boolean IMAP `SEARCH` AST parser and evaluator (RFC 9051 §6.4.4).
//!
//! Supports implicit `AND`, `OR`, `NOT`, nested parentheses, flag predicates,
//! `FROM`/`TO`/`SUBJECT`/`BODY`/`TEXT`, `HEADER <name> <val>`, `SINCE`/`BEFORE`/`ON`,
//! `LARGER`/`SMALLER`, `UID <set>`, and `MODSEQ <n>`.

use std::collections::HashSet;

use meghaduta_domain::{Flag, Mail, MailId, MessageReference};
use meghaduta_search::{extract_search_document, SearchField};

use crate::command::SequenceRange;

/// Maximum parenthesis / negation nesting depth to prevent stack exhaustion.
pub const MAX_SEARCH_DEPTH: usize = 16;

/// Parsed boolean IMAP `SEARCH` AST node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchExpr {
    /// Matches every message (`ALL`).
    All,
    /// Matches presence (`true`) or absence (`false`) of a [`Flag`].
    HasFlag(Flag, bool),
    /// Substring / full-text match on a logical [`SearchField`].
    Text(SearchField, String),
    /// Substring match against an arbitrary RFC 5322 header name.
    Header(String, String),
    /// `SINCE <date>` (inclusive).
    Since(time::Date),
    /// `BEFORE <date>` (exclusive).
    Before(time::Date),
    /// `ON <date>` (exact calendar date).
    On(time::Date),
    /// `LARGER <octets>`.
    Larger(usize),
    /// `SMALLER <octets>`.
    Smaller(usize),
    /// `UID <set>`.
    UidSet(Vec<SequenceRange>),
    /// `MODSEQ <n>` (CONDSTORE RFC 7162).
    ModSeq(u64),
    /// Logical negation (`NOT <expr>`).
    Not(Box<SearchExpr>),
    /// Implicit logical conjunction (`<expr> <expr> ...`).
    And(Vec<SearchExpr>),
    /// Logical disjunction (`OR <lhs> <rhs>`).
    Or(Box<SearchExpr>, Box<SearchExpr>),
}

/// Parses an IMAP `SEARCH` criteria string into a [`SearchExpr`] AST.
///
/// # Errors
///
/// Returns an error string on unsupported keywords, malformed dates/numbers, or excessive nesting.
pub fn parse_search_expr(raw: &str) -> Result<SearchExpr, String> {
    let tokens = tokenize(raw)?;
    if tokens.is_empty() {
        return Ok(SearchExpr::All);
    }
    let mut pos = 0usize;
    let expr = parse_and(&tokens, &mut pos, 0, false)?;
    if pos < tokens.len() {
        return Err(format!("unexpected token '{}'", tokens[pos]));
    }
    Ok(expr)
}

/// Collects simple top-level text search predicates that can be accelerated via Tantivy.
#[must_use]
pub fn extract_simple_text_query(expr: &SearchExpr) -> Option<(SearchField, &str)> {
    match expr {
        SearchExpr::Text(field, needle) => Some((*field, needle.as_str())),
        _ => None,
    }
}

/// Evaluates a parsed [`SearchExpr`] against a live message reference and optional mail payload.
#[must_use]
pub fn eval_search_expr(
    expr: &SearchExpr,
    reference: &MessageReference,
    mail: &Mail,
    user: &str,
    modseq: u64,
    tantivy_hits: Option<&HashSet<MailId>>,
) -> bool {
    match expr {
        SearchExpr::All => true,
        SearchExpr::HasFlag(flag, expected) => reference.flags.contains(flag) == *expected,
        SearchExpr::Text(field, needle) => {
            if let Some(hits) = tantivy_hits {
                return hits.contains(&reference.mail_id);
            }
            let needle_lower = needle.to_ascii_lowercase();
            let doc = extract_search_document(user, &reference.folder, reference.uid.get(), mail);
            match field {
                SearchField::From => doc.from.to_ascii_lowercase().contains(&needle_lower),
                SearchField::To => doc.to.to_ascii_lowercase().contains(&needle_lower),
                SearchField::Subject => doc.subject.to_ascii_lowercase().contains(&needle_lower),
                SearchField::Body => doc.body.to_ascii_lowercase().contains(&needle_lower),
                SearchField::AllText => {
                    doc.from.to_ascii_lowercase().contains(&needle_lower)
                        || doc.to.to_ascii_lowercase().contains(&needle_lower)
                        || doc.subject.to_ascii_lowercase().contains(&needle_lower)
                        || doc.body.to_ascii_lowercase().contains(&needle_lower)
                }
            }
        }
        SearchExpr::Header(name, needle) => {
            let needle_lower = needle.to_ascii_lowercase();
            meghaduta_domain::auth_processors::extract_header(mail.message.as_slice(), name)
                .is_some_and(|v| v.to_ascii_lowercase().contains(&needle_lower))
        }
        SearchExpr::Since(d) => reference.received_at.date() >= *d,
        SearchExpr::Before(d) => reference.received_at.date() < *d,
        SearchExpr::On(d) => reference.received_at.date() == *d,
        SearchExpr::Larger(n) => mail.message.size_bytes() > *n,
        SearchExpr::Smaller(n) => mail.message.size_bytes() < *n,
        SearchExpr::UidSet(ranges) => ranges
            .iter()
            .any(|r| r.contains(reference.uid.get(), u32::MAX)),
        SearchExpr::ModSeq(min) => modseq >= *min,
        SearchExpr::Not(inner) => !eval_search_expr(inner, reference, mail, user, modseq, None),
        SearchExpr::And(items) => items
            .iter()
            .all(|e| eval_search_expr(e, reference, mail, user, modseq, None)),
        SearchExpr::Or(lhs, rhs) => {
            eval_search_expr(lhs, reference, mail, user, modseq, None)
                || eval_search_expr(rhs, reference, mail, user, modseq, None)
        }
    }
}

fn tokenize(raw: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut chars = raw.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_ascii_whitespace() {
            chars.next();
        } else if ch == '(' || ch == ')' {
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
                return Err("unterminated quoted string in SEARCH".to_string());
            }
            tokens.push(s);
        } else {
            let mut s = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_ascii_whitespace() || c == '(' || c == ')' {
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

fn parse_and(
    tokens: &[String],
    pos: &mut usize,
    depth: usize,
    in_parens: bool,
) -> Result<SearchExpr, String> {
    if depth > MAX_SEARCH_DEPTH {
        return Err("SEARCH nesting depth limit exceeded".to_string());
    }
    let mut items = Vec::new();
    while *pos < tokens.len() {
        if tokens[*pos] == ")" {
            if in_parens {
                *pos += 1;
                break;
            }
            return Err("unexpected ')' in SEARCH".to_string());
        }
        items.push(parse_atom(tokens, pos, depth)?);
    }
    match items.len() {
        0 => Ok(SearchExpr::All),
        1 => Ok(items.remove(0)),
        _ => Ok(SearchExpr::And(items)),
    }
}

fn parse_atom(tokens: &[String], pos: &mut usize, depth: usize) -> Result<SearchExpr, String> {
    if depth > MAX_SEARCH_DEPTH {
        return Err("SEARCH nesting depth limit exceeded".to_string());
    }
    let tok = tokens
        .get(*pos)
        .ok_or_else(|| "unexpected end of SEARCH".to_string())?;
    *pos += 1;

    if tok == "(" {
        return parse_and(tokens, pos, depth + 1, true);
    }
    let upper = tok.to_ascii_uppercase();
    match upper.as_str() {
        "ALL" => Ok(SearchExpr::All),
        "SEEN" => Ok(SearchExpr::HasFlag(Flag::Seen, true)),
        "UNSEEN" => Ok(SearchExpr::HasFlag(Flag::Seen, false)),
        "ANSWERED" => Ok(SearchExpr::HasFlag(Flag::Answered, true)),
        "UNANSWERED" => Ok(SearchExpr::HasFlag(Flag::Answered, false)),
        "FLAGGED" => Ok(SearchExpr::HasFlag(Flag::Flagged, true)),
        "UNFLAGGED" => Ok(SearchExpr::HasFlag(Flag::Flagged, false)),
        "DELETED" => Ok(SearchExpr::HasFlag(Flag::Deleted, true)),
        "UNDELETED" => Ok(SearchExpr::HasFlag(Flag::Deleted, false)),
        "DRAFT" => Ok(SearchExpr::HasFlag(Flag::Draft, true)),
        "UNDRAFT" => Ok(SearchExpr::HasFlag(Flag::Draft, false)),
        "NOT" => {
            let inner = parse_atom(tokens, pos, depth + 1)?;
            Ok(SearchExpr::Not(Box::new(inner)))
        }
        "OR" => {
            let lhs = parse_atom(tokens, pos, depth + 1)?;
            let rhs = parse_atom(tokens, pos, depth + 1)?;
            Ok(SearchExpr::Or(Box::new(lhs), Box::new(rhs)))
        }
        "FROM" => Ok(SearchExpr::Text(
            SearchField::From,
            next_arg(tokens, pos, "FROM")?,
        )),
        "TO" => Ok(SearchExpr::Text(
            SearchField::To,
            next_arg(tokens, pos, "TO")?,
        )),
        "SUBJECT" => Ok(SearchExpr::Text(
            SearchField::Subject,
            next_arg(tokens, pos, "SUBJECT")?,
        )),
        "BODY" => Ok(SearchExpr::Text(
            SearchField::Body,
            next_arg(tokens, pos, "BODY")?,
        )),
        "TEXT" => Ok(SearchExpr::Text(
            SearchField::AllText,
            next_arg(tokens, pos, "TEXT")?,
        )),
        "HEADER" => {
            let k = next_arg(tokens, pos, "HEADER name")?;
            let v = next_arg(tokens, pos, "HEADER value")?;
            Ok(SearchExpr::Header(k, v))
        }
        "SINCE" => {
            let arg = next_arg(tokens, pos, "SINCE")?;
            parse_imap_date(&arg)
                .map(SearchExpr::Since)
                .ok_or_else(|| format!("invalid SINCE date '{arg}'"))
        }
        "BEFORE" => {
            let arg = next_arg(tokens, pos, "BEFORE")?;
            parse_imap_date(&arg)
                .map(SearchExpr::Before)
                .ok_or_else(|| format!("invalid BEFORE date '{arg}'"))
        }
        "ON" => {
            let arg = next_arg(tokens, pos, "ON")?;
            parse_imap_date(&arg)
                .map(SearchExpr::On)
                .ok_or_else(|| format!("invalid ON date '{arg}'"))
        }
        "LARGER" => {
            let arg = next_arg(tokens, pos, "LARGER")?;
            arg.parse::<usize>()
                .map(SearchExpr::Larger)
                .map_err(|_| format!("invalid LARGER size '{arg}'"))
        }
        "SMALLER" => {
            let arg = next_arg(tokens, pos, "SMALLER")?;
            arg.parse::<usize>()
                .map(SearchExpr::Smaller)
                .map_err(|_| format!("invalid SMALLER size '{arg}'"))
        }
        "UID" => {
            let arg = next_arg(tokens, pos, "UID")?;
            let ranges = parse_sequence_set(&arg)
                .ok_or_else(|| format!("invalid UID sequence set '{arg}'"))?;
            Ok(SearchExpr::UidSet(ranges))
        }
        "MODSEQ" => {
            let arg = next_arg(tokens, pos, "MODSEQ")?;
            arg.parse::<u64>()
                .map(SearchExpr::ModSeq)
                .map_err(|_| format!("invalid MODSEQ '{arg}'"))
        }
        other => Err(format!("Unsupported SEARCH criteria: {other}")),
    }
}

fn next_arg(tokens: &[String], pos: &mut usize, ctx: &str) -> Result<String, String> {
    let val = tokens
        .get(*pos)
        .ok_or_else(|| format!("missing argument for {ctx}"))?;
    *pos += 1;
    Ok(val.clone())
}

/// Parses a comma-separated list of [`SequenceRange`]s (e.g., `1:3,7,10:*`).
#[must_use]
pub fn parse_sequence_set(raw: &str) -> Option<Vec<SequenceRange>> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        out.push(SequenceRange::parse(part)?);
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Parses an RFC 9051 `date-text` token (`DD-Mon-YYYY`).
#[must_use]
pub fn parse_imap_date(raw: &str) -> Option<time::Date> {
    let mut parts = raw.split('-');
    let day = parts.next()?.parse::<u8>().ok()?;
    let mon_str = parts.next()?;
    let year = parts.next()?.parse::<i32>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let month = match mon_str.to_ascii_lowercase().as_str() {
        "jan" => time::Month::January,
        "feb" => time::Month::February,
        "mar" => time::Month::March,
        "apr" => time::Month::April,
        "may" => time::Month::May,
        "jun" => time::Month::June,
        "jul" => time::Month::July,
        "aug" => time::Month::August,
        "sep" => time::Month::September,
        "oct" => time::Month::October,
        "nov" => time::Month::November,
        "dec" => time::Month::December,
        _ => return None,
    };
    time::Date::from_calendar_date(year, month, day).ok()
}
