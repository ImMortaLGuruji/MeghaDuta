//! RFC 9051 IMAP4rev2 tagged command parser.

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

/// Supported RFC 9051 / RFC 2177 IMAP4rev2 commands.
#[derive(Debug)]
pub enum ImapCommand {
    /// `CAPABILITY`
    Capability,
    /// `NOOP`
    Noop,
    /// `LOGOUT`
    Logout,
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
        /// Mailbox pattern.
        mailbox: String,
    },
    /// `SELECT <mailbox>` (read-write)
    Select(String),
    /// `EXAMINE <mailbox>` (read-only)
    Examine(String),
    /// `FETCH` or `UID FETCH`
    Fetch {
        /// `true` when invoked as `UID FETCH`.
        uid_mode: bool,
        /// Sequence or UID range.
        range: SequenceRange,
        /// Requested data items string (e.g., `(FLAGS UID BODY[])`).
        items: String,
    },
    /// `STORE` or `UID STORE`
    Store {
        /// `true` when invoked as `UID STORE`.
        uid_mode: bool,
        /// Sequence or UID range.
        range: SequenceRange,
        /// Replace, Add, or Remove.
        action: StoreAction,
        /// Suppress untagged `* FETCH` responses (`.SILENT`).
        silent: bool,
        /// Target flags.
        flags: Vec<Flag>,
    },
    /// `SEARCH <criteria>`
    Search {
        /// `true` when invoked as `UID SEARCH`.
        uid_mode: bool,
        /// Search criteria token (`ALL`, `UNSEEN`, `SEEN`, `FLAGGED`).
        criteria: String,
    },
    /// `EXPUNGE`
    Expunge,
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
            "EXPUNGE" => ImapCommand::Expunge,
            "IDLE" => ImapCommand::Idle,
            "CLOSE" => ImapCommand::Close,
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
            "SELECT" => {
                if args_raw.is_empty() {
                    return Err(ParseImapError::BadSyntax("SELECT requires mailbox"));
                }
                ImapCommand::Select(unquote(args_raw))
            }
            "EXAMINE" => {
                if args_raw.is_empty() {
                    return Err(ParseImapError::BadSyntax("EXAMINE requires mailbox"));
                }
                ImapCommand::Examine(unquote(args_raw))
            }
            "FETCH" => parse_fetch(false, args_raw)?,
            "STORE" => parse_store(false, args_raw)?,
            "SEARCH" => ImapCommand::Search {
                uid_mode: false,
                criteria: args_raw.to_ascii_uppercase(),
            },
            "UID" => {
                let (sub_raw, sub_args) = args_raw
                    .split_once(' ')
                    .ok_or(ParseImapError::BadSyntax("UID requires subcommand"))?;
                match sub_raw.to_ascii_uppercase().as_str() {
                    "FETCH" => parse_fetch(true, sub_args.trim())?,
                    "STORE" => parse_store(true, sub_args.trim())?,
                    "SEARCH" => ImapCommand::Search {
                        uid_mode: true,
                        criteria: sub_args.trim().to_ascii_uppercase(),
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

fn parse_fetch(uid_mode: bool, args: &str) -> Result<ImapCommand, ParseImapError> {
    let (seq, items) = args.split_once(' ').ok_or(ParseImapError::BadSyntax(
        "FETCH requires sequence and items",
    ))?;
    let range =
        SequenceRange::parse(seq).ok_or(ParseImapError::BadSyntax("invalid FETCH sequence set"))?;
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
        SequenceRange::parse(seq).ok_or(ParseImapError::BadSyntax("invalid STORE sequence set"))?;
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
