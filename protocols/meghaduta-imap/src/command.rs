//! RFC 9051 IMAP4rev2 tagged command parser (including folder mutations,
//! `APPEND`, `COPY`, `MOVE`, `STATUS`, `NAMESPACE`, and `UID EXPUNGE`).

use meghaduta_domain::Flag;
use secrecy::SecretString;

/// Tagged IMAP command (`<tag> <command> [args]`).
#[derive(Debug)]
pub struct TaggedCommand {
    /// Client-chosen command tag (e.g., `"A001"`).
    pub tag: String,
    /// Parsed command variant.
    pub command: ImapCommand,
}

/// Sequence or UID range specification (`1`, `1:5`, `1:*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequenceRange {
    /// Inclusive start (1-indexed).
    pub start: u32,
    /// Inclusive end (`None` represents `*` / highest).
    pub end: Option<u32>,
}

impl SequenceRange {
    /// Parses a single `n`, `n:m`, or `n:*` range token.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if let Some((a, b)) = trimmed.split_once(':') {
            let start = a.parse::<u32>().ok().filter(|&v| v > 0)?;
            let end = if b == "*" {
                None
            } else {
                Some(b.parse::<u32>().ok().filter(|&v| v > 0)?)
            };
            Some(Self { start, end })
        } else if trimmed == "*" {
            Some(Self {
                start: u32::MAX,
                end: None,
            })
        } else {
            let n = trimmed.parse::<u32>().ok().filter(|&v| v > 0)?;
            Some(Self {
                start: n,
                end: Some(n),
            })
        }
    }

    /// Returns `true` if `val` falls inside this range given `max_val`.
    #[must_use]
    pub fn contains(&self, val: u32, max_val: u32) -> bool {
        let s = if self.start == u32::MAX {
            max_val
        } else {
            self.start
        };
        let e = self.end.unwrap_or(max_val);
        val >= s.min(e) && val <= s.max(e)
    }
}

/// Comma-separated IMAP sequence or UID set (e.g., `1,3:5,9:*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequenceSet(pub Vec<SequenceRange>);

impl SequenceSet {
    /// Parses a comma-separated sequence set string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let mut ranges = Vec::new();
        for part in raw.trim().split(',') {
            ranges.push(SequenceRange::parse(part)?);
        }
        if ranges.is_empty() {
            None
        } else {
            Some(Self(ranges))
        }
    }

    /// Returns `true` if `val` falls inside any range in this set given `max_val`.
    #[must_use]
    pub fn contains(&self, val: u32, max_val: u32) -> bool {
        self.0.iter().any(|r| r.contains(val, max_val))
    }
}

/// `STORE` flag mutation mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreAction {
    /// Replace all flags (`FLAGS`).
    Replace,
    /// Add flags (`+FLAGS`).
    Add,
    /// Remove flags (`-FLAGS`).
    Remove,
}

/// Supported RFC 9051 / RFC 2177 / RFC 6851 / RFC 7162 IMAP4rev2 commands.
#[derive(Debug)]
pub enum ImapCommand {
    /// `CAPABILITY`
    Capability,
    /// `NOOP`
    Noop,
    /// `LOGOUT`
    Logout,
    /// `NAMESPACE` (RFC 2342)
    Namespace,
    /// `ENABLE <capability>...` (RFC 5161)
    Enable(Vec<String>),
    /// `LOGIN <username> <password>`
    Login {
        /// Account username.
        username: String,
        /// Account password wrapped in [`SecretString`].
        password: SecretString,
    },
    /// `LIST <reference> <mailbox>`
    List {
        /// Reference name.
        reference: String,
        /// Mailbox pattern (`*`, `%`).
        mailbox: String,
    },
    /// `CREATE <mailbox>`
    Create(String),
    /// `DELETE <mailbox>`
    Delete(String),
    /// `RENAME <old> <new>`
    Rename {
        /// Source mailbox name.
        from: String,
        /// Target mailbox name.
        to: String,
    },
    /// `SUBSCRIBE <mailbox>`
    Subscribe(String),
    /// `UNSUBSCRIBE <mailbox>`
    Unsubscribe(String),
    /// `STATUS <mailbox> (<items>)`
    Status {
        /// Target mailbox name.
        mailbox: String,
        /// Requested status items (uppercase).
        items: String,
    },
    /// `SELECT <mailbox>` (read-write)
    Select(String),
    /// `EXAMINE <mailbox>` (read-only)
    Examine(String),
    /// `APPEND <mailbox> [(<flags>)] {<size>}`
    Append {
        /// Destination mailbox name.
        mailbox: String,
        /// Initial flags to set on the appended message.
        flags: Vec<Flag>,
        /// Exact literal byte count to read following continuation `+`.
        size: usize,
    },
    /// `FETCH` or `UID FETCH`
    Fetch {
        /// `true` when invoked as `UID FETCH`.
        uid_mode: bool,
        /// Sequence or UID set.
        range: SequenceSet,
        /// Requested data items string (e.g., `(FLAGS UID BODY[])`).
        items: String,
    },
    /// `STORE` or `UID STORE`
    Store {
        /// `true` when invoked as `UID STORE`.
        uid_mode: bool,
        /// Sequence or UID set.
        range: SequenceSet,
        /// Replace, Add, or Remove.
        action: StoreAction,
        /// Suppress untagged `* FETCH` responses (`.SILENT`).
        silent: bool,
        /// Target flags.
        flags: Vec<Flag>,
    },
    /// `COPY` or `UID COPY`
    Copy {
        /// `true` when invoked as `UID COPY`.
        uid_mode: bool,
        /// Sequence or UID set.
        range: SequenceSet,
        /// Destination mailbox name.
        mailbox: String,
    },
    /// `MOVE` or `UID MOVE` (RFC 6851)
    Move {
        /// `true` when invoked as `UID MOVE`.
        uid_mode: bool,
        /// Sequence or UID set.
        range: SequenceSet,
        /// Destination mailbox name.
        mailbox: String,
    },
    /// `SEARCH <criteria>`
    Search {
        /// `true` when invoked as `UID SEARCH`.
        uid_mode: bool,
        /// Search criteria string (supports full boolean AST).
        criteria: String,
    },
    /// `EXPUNGE`
    Expunge,
    /// `UID EXPUNGE <uid-set>` (RFC 4315 / RFC 9051)
    UidExpunge(SequenceSet),
    /// `IDLE` (RFC 2177)
    Idle,
    /// `CLOSE`
    Close,
}

/// Command parsing failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseImapError {
    /// Missing tag or command verb.
    BadSyntax(&'static str),
}

impl TaggedCommand {
    /// Parses a raw IMAP command line into a [`TaggedCommand`].
    ///
    /// # Errors
    ///
    /// Returns [`ParseImapError::BadSyntax`] if the tag, verb, or arguments are malformed.
    pub fn parse(line: &str) -> Result<Self, ParseImapError> {
        let trimmed = line.trim();
        let (tag, rest) = trimmed
            .split_once(' ')
            .ok_or(ParseImapError::BadSyntax("expected <tag> <command>"))?;
        if tag.is_empty() {
            return Err(ParseImapError::BadSyntax("empty tag"));
        }

        let (verb_raw, args_raw) = match rest.trim().split_once(' ') {
            Some((v, a)) => (v, a.trim()),
            None => (rest.trim(), ""),
        };
        let verb = verb_raw.to_ascii_uppercase();

        let command = match verb.as_str() {
            "CAPABILITY" => ImapCommand::Capability,
            "NOOP" => ImapCommand::Noop,
            "LOGOUT" => ImapCommand::Logout,
            "NAMESPACE" => ImapCommand::Namespace,
            "EXPUNGE" => ImapCommand::Expunge,
            "IDLE" => ImapCommand::Idle,
            "CLOSE" => ImapCommand::Close,
            "ENABLE" => ImapCommand::Enable(
                args_raw
                    .split_whitespace()
                    .map(str::to_ascii_uppercase)
                    .collect(),
            ),
            "LOGIN" => {
                let (u, p) = args_raw.split_once(' ').ok_or(ParseImapError::BadSyntax(
                    "LOGIN requires user and password",
                ))?;
                ImapCommand::Login {
                    username: unquote(u),
                    password: SecretString::from(unquote(p.trim())),
                }
            }
            "LIST" => {
                let (r, m) = args_raw.split_once(' ').ok_or(ParseImapError::BadSyntax(
                    "LIST requires reference and mailbox",
                ))?;
                ImapCommand::List {
                    reference: unquote(r),
                    mailbox: unquote(m.trim()),
                }
            }
            "CREATE" => {
                if args_raw.is_empty() {
                    return Err(ParseImapError::BadSyntax("CREATE requires mailbox"));
                }
                ImapCommand::Create(unquote(args_raw))
            }
            "DELETE" => {
                if args_raw.is_empty() {
                    return Err(ParseImapError::BadSyntax("DELETE requires mailbox"));
                }
                ImapCommand::Delete(unquote(args_raw))
            }
            "RENAME" => {
                let (from, to) = args_raw.split_once(' ').ok_or(ParseImapError::BadSyntax(
                    "RENAME requires source and target mailboxes",
                ))?;
                ImapCommand::Rename {
                    from: unquote(from),
                    to: unquote(to.trim()),
                }
            }
            "SUBSCRIBE" => {
                if args_raw.is_empty() {
                    return Err(ParseImapError::BadSyntax("SUBSCRIBE requires mailbox"));
                }
                ImapCommand::Subscribe(unquote(args_raw))
            }
            "UNSUBSCRIBE" => {
                if args_raw.is_empty() {
                    return Err(ParseImapError::BadSyntax("UNSUBSCRIBE requires mailbox"));
                }
                ImapCommand::Unsubscribe(unquote(args_raw))
            }
            "STATUS" => {
                let (mb, items) = args_raw.split_once(' ').ok_or(ParseImapError::BadSyntax(
                    "STATUS requires mailbox and items",
                ))?;
                ImapCommand::Status {
                    mailbox: unquote(mb),
                    items: items.trim().to_ascii_uppercase(),
                }
            }
            "SELECT" => {
                if args_raw.is_empty() {
                    return Err(ParseImapError::BadSyntax("SELECT requires mailbox"));
                }
                ImapCommand::Select(parse_mailbox_arg(args_raw))
            }
            "EXAMINE" => {
                if args_raw.is_empty() {
                    return Err(ParseImapError::BadSyntax("EXAMINE requires mailbox"));
                }
                ImapCommand::Examine(parse_mailbox_arg(args_raw))
            }
            "APPEND" => parse_append(args_raw)?,
            "FETCH" => parse_fetch(false, args_raw)?,
            "STORE" => parse_store(false, args_raw)?,
            "COPY" => parse_copy_move(false, false, args_raw)?,
            "MOVE" => parse_copy_move(false, true, args_raw)?,
            "SEARCH" => ImapCommand::Search {
                uid_mode: false,
                criteria: args_raw.to_string(),
            },
            "UID" => {
                let (sub_raw, sub_args) = args_raw
                    .split_once(' ')
                    .ok_or(ParseImapError::BadSyntax("UID requires subcommand"))?;
                match sub_raw.to_ascii_uppercase().as_str() {
                    "FETCH" => parse_fetch(true, sub_args.trim())?,
                    "STORE" => parse_store(true, sub_args.trim())?,
                    "COPY" => parse_copy_move(true, false, sub_args.trim())?,
                    "MOVE" => parse_copy_move(true, true, sub_args.trim())?,
                    "EXPUNGE" => {
                        let range = SequenceSet::parse(sub_args.trim()).ok_or(
                            ParseImapError::BadSyntax("invalid UID EXPUNGE sequence set"),
                        )?;
                        ImapCommand::UidExpunge(range)
                    }
                    "SEARCH" => ImapCommand::Search {
                        uid_mode: true,
                        criteria: sub_args.trim().to_string(),
                    },
                    _ => return Err(ParseImapError::BadSyntax("unsupported UID subcommand")),
                }
            }
            _ => return Err(ParseImapError::BadSyntax("unknown IMAP command")),
        };

        Ok(Self {
            tag: tag.to_string(),
            command,
        })
    }
}

fn parse_mailbox_arg(args: &str) -> String {
    let trimmed = args.trim();
    if let Some(after_quote) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = after_quote.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(esc) = chars.next() {
                    out.push(esc);
                }
            } else if c == '"' {
                break;
            } else {
                out.push(c);
            }
        }
        out
    } else {
        trimmed
            .split_whitespace()
            .next()
            .unwrap_or(trimmed)
            .to_string()
    }
}

fn parse_append(args: &str) -> Result<ImapCommand, ParseImapError> {
    let (mb_raw, rest) = args.split_once(' ').ok_or(ParseImapError::BadSyntax(
        "APPEND requires mailbox and literal size",
    ))?;
    let mailbox = unquote(mb_raw);
    let rest_trim = rest.trim();
    let (flags, after_flags) = if rest_trim.starts_with('(') {
        let close = rest_trim
            .find(')')
            .ok_or(ParseImapError::BadSyntax("unclosed APPEND flag list"))?;
        let flags = parse_flag_list(&rest_trim[..=close]);
        (flags, rest_trim[close + 1..].trim())
    } else {
        (Vec::new(), rest_trim)
    };
    // Skip optional RFC 9051 §6.3.11 quoted date-time argument.
    let size_part = if let Some(after_open) = after_flags.strip_prefix('"') {
        let close = after_open
            .find('"')
            .ok_or(ParseImapError::BadSyntax("unclosed APPEND date-time"))?;
        after_open[close + 1..].trim()
    } else {
        after_flags
    };
    let lit = size_part
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or(ParseImapError::BadSyntax(
            "APPEND requires {<size>} literal",
        ))?;
    let lit_clean = lit.strip_suffix('+').unwrap_or(lit);
    let size = lit_clean
        .parse::<usize>()
        .map_err(|_| ParseImapError::BadSyntax("invalid APPEND literal size"))?;
    Ok(ImapCommand::Append {
        mailbox,
        flags,
        size,
    })
}

fn parse_copy_move(
    uid_mode: bool,
    is_move: bool,
    args: &str,
) -> Result<ImapCommand, ParseImapError> {
    let (seq, mb) = args.split_once(' ').ok_or(ParseImapError::BadSyntax(
        "COPY/MOVE requires sequence and mailbox",
    ))?;
    let range = SequenceSet::parse(seq)
        .ok_or(ParseImapError::BadSyntax("invalid COPY/MOVE sequence set"))?;
    let mailbox = unquote(mb.trim());
    if is_move {
        Ok(ImapCommand::Move {
            uid_mode,
            range,
            mailbox,
        })
    } else {
        Ok(ImapCommand::Copy {
            uid_mode,
            range,
            mailbox,
        })
    }
}

fn parse_fetch(uid_mode: bool, args: &str) -> Result<ImapCommand, ParseImapError> {
    let (seq, items) = args.split_once(' ').ok_or(ParseImapError::BadSyntax(
        "FETCH requires sequence and items",
    ))?;
    let range =
        SequenceSet::parse(seq).ok_or(ParseImapError::BadSyntax("invalid FETCH sequence set"))?;
    Ok(ImapCommand::Fetch {
        uid_mode,
        range,
        items: items.trim().to_ascii_uppercase(),
    })
}

fn parse_store(uid_mode: bool, args: &str) -> Result<ImapCommand, ParseImapError> {
    let mut parts = args.splitn(3, ' ');
    let seq = parts
        .next()
        .ok_or(ParseImapError::BadSyntax("STORE requires sequence"))?;
    let mode_str = parts
        .next()
        .ok_or(ParseImapError::BadSyntax("STORE requires flag mode"))?;
    let flags_str = parts
        .next()
        .ok_or(ParseImapError::BadSyntax("STORE requires flag list"))?;

    let range =
        SequenceSet::parse(seq).ok_or(ParseImapError::BadSyntax("invalid STORE sequence set"))?;
    let upper_mode = mode_str.to_ascii_uppercase();
    let silent = upper_mode.ends_with(".SILENT");
    let action = if upper_mode.starts_with("+FLAGS") {
        StoreAction::Add
    } else if upper_mode.starts_with("-FLAGS") {
        StoreAction::Remove
    } else if upper_mode.starts_with("FLAGS") {
        StoreAction::Replace
    } else {
        return Err(ParseImapError::BadSyntax("invalid STORE mode"));
    };

    let flags = parse_flag_list(flags_str);
    Ok(ImapCommand::Store {
        uid_mode,
        range,
        action,
        silent,
        flags,
    })
}

fn parse_flag_list(raw: &str) -> Vec<Flag> {
    let inner = raw.trim().trim_start_matches('(').trim_end_matches(')');
    inner
        .split_whitespace()
        .filter_map(|tok| match tok.to_ascii_lowercase().as_str() {
            "\\seen" => Some(Flag::Seen),
            "\\answered" => Some(Flag::Answered),
            "\\flagged" => Some(Flag::Flagged),
            "\\deleted" => Some(Flag::Deleted),
            "\\draft" => Some(Flag::Draft),
            other if !other.is_empty() => Some(Flag::Custom(tok.to_string())),
            _ => None,
        })
        .collect()
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}
