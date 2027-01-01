//! RFC 5321 / 3207 / 4954 SMTP command parser ("Parse, Don't Validate").

use meghaduta_domain::{EmailAddress, ForwardPath, Hostname, ReversePath};

/// Parsed SMTP wire command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmtpCommand {
    /// `EHLO <domain>`
    Ehlo(Hostname),
    /// `HELO <domain>`
    Helo(Hostname),
    /// `STARTTLS`
    StartTls,
    /// `AUTH <mechanism> [initial-response]`
    Auth {
        /// SASL mechanism name (e.g., `"PLAIN"`, `"LOGIN"`).
        mechanism: String,
        /// Optional base64 initial-response argument.
        initial_response: Option<String>,
    },
    /// `MAIL FROM:<reverse-path> [SMTPUTF8]`
    MailFrom {
        /// Parsed reverse-path address (or null `<>`).
        reverse_path: ReversePath,
        /// Whether the client negotiated `SMTPUTF8` (RFC 6531 / RFC 6532) for this transaction.
        smtp_utf8: bool,
    },
    /// `RCPT TO:<forward-path>`
    RcptTo(ForwardPath),
    /// `RCPT TO:<Postmaster>` without a domain (RFC 5321 4.1.1.3).
    RcptPostmaster,
    /// `DATA`
    Data,
    /// `RSET`
    Rset,
    /// `NOOP`
    Noop,
    /// `QUIT`
    Quit,
    /// `VRFY` / `EXPN` (disabled on Port 25 per security policy).
    DisabledPolicy(&'static str),
    /// `BDAT` / `CHUNKING` (disabled in v0.1.0 per SMTP-smuggling defense).
    UnsupportedChunking,
}

/// Result of parsing a raw SMTP command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseCommandError {
    /// Unrecognized command verb.
    UnknownCommand,
    /// Syntax error in command arguments (returns `501 5.5.4` or `500 5.5.2`).
    SyntaxError(&'static str),
}

impl SmtpCommand {
    /// Parses a single SMTP command line (without trailing `<CRLF>`).
    ///
    /// # Errors
    ///
    /// Returns [`ParseCommandError`] if the command verb is unknown or arguments are malformed.
    pub fn parse(line: &str) -> Result<Self, ParseCommandError> {
        Self::parse_with_utf8(line, false)
    }

    /// Parses a single SMTP command line with optional `SMTPUTF8` transaction state.
    ///
    /// # Errors
    ///
    /// Returns [`ParseCommandError`] if the command verb is unknown or arguments are malformed.
    pub fn parse_with_utf8(line: &str, smtp_utf8: bool) -> Result<Self, ParseCommandError> {
        let trimmed = line.trim_end_matches([' ', '\t']);
        if trimmed.is_empty() {
            return Err(ParseCommandError::UnknownCommand);
        }

        let (verb_raw, arg_raw) = match trimmed.split_once(' ') {
            Some((v, a)) => (v, a.trim()),
            None => (trimmed, ""),
        };
        let verb = verb_raw.to_ascii_uppercase();

        match verb.as_str() {
            "EHLO" => {
                let host = Hostname::parse(arg_raw)
                    .map_err(|_| ParseCommandError::SyntaxError("invalid EHLO domain"))?;
                Ok(Self::Ehlo(host))
            }
            "HELO" => {
                let host = Hostname::parse(arg_raw)
                    .map_err(|_| ParseCommandError::SyntaxError("invalid HELO domain"))?;
                Ok(Self::Helo(host))
            }
            "STARTTLS" => {
                if !arg_raw.is_empty() {
                    return Err(ParseCommandError::SyntaxError(
                        "STARTTLS takes no parameters",
                    ));
                }
                Ok(Self::StartTls)
            }
            "AUTH" => {
                if arg_raw.is_empty() {
                    return Err(ParseCommandError::SyntaxError("AUTH requires mechanism"));
                }
                let mut parts = arg_raw.splitn(2, ' ');
                let mech = parts.next().unwrap_or("").trim().to_ascii_uppercase();
                let init = parts
                    .next()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                Ok(Self::Auth {
                    mechanism: mech,
                    initial_response: init,
                })
            }
            "MAIL" => parse_mail_from(arg_raw),
            "RCPT" => parse_rcpt_to(arg_raw, smtp_utf8),
            "DATA" => {
                if !arg_raw.is_empty() {
                    return Err(ParseCommandError::SyntaxError("DATA takes no parameters"));
                }
                Ok(Self::Data)
            }
            "RSET" => Ok(Self::Rset),
            "NOOP" => Ok(Self::Noop),
            "QUIT" => Ok(Self::Quit),
            "VRFY" => Ok(Self::DisabledPolicy("VRFY")),
            "EXPN" => Ok(Self::DisabledPolicy("EXPN")),
            "BDAT" => Ok(Self::UnsupportedChunking),
            _ => Err(ParseCommandError::UnknownCommand),
        }
    }
}

fn parse_mail_from(arg: &str) -> Result<SmtpCommand, ParseCommandError> {
    let upper = arg.to_ascii_uppercase();
    if !upper.starts_with("FROM:") {
        return Err(ParseCommandError::SyntaxError("expected MAIL FROM:<addr>"));
    }
    let after_colon = arg[5..].trim();
    let mut tokens = after_colon.split_whitespace();
    let path_token = tokens.next().unwrap_or("");
    let smtp_utf8 = tokens.any(|t| t.eq_ignore_ascii_case("SMTPUTF8"));
    let inner = strip_angle_brackets(path_token)
        .ok_or(ParseCommandError::SyntaxError("MAIL FROM requires <...>"))?;

    if inner.is_empty() {
        return Ok(SmtpCommand::MailFrom {
            reverse_path: ReversePath::Null,
            smtp_utf8,
        });
    }
    let addr = if smtp_utf8 {
        EmailAddress::parse_smtputf8(inner)
    } else {
        EmailAddress::parse(inner)
    }
    .map_err(|_| ParseCommandError::SyntaxError("invalid MAIL FROM address"))?;
    Ok(SmtpCommand::MailFrom {
        reverse_path: ReversePath::Address(addr),
        smtp_utf8,
    })
}

fn parse_rcpt_to(arg: &str, smtp_utf8: bool) -> Result<SmtpCommand, ParseCommandError> {
    let upper = arg.to_ascii_uppercase();
    if !upper.starts_with("TO:") {
        return Err(ParseCommandError::SyntaxError("expected RCPT TO:<addr>"));
    }
    let after_colon = arg[3..].trim();
    let path_token = after_colon.split_whitespace().next().unwrap_or("");
    let inner = strip_angle_brackets(path_token)
        .ok_or(ParseCommandError::SyntaxError("RCPT TO requires <...>"))?;
    if inner.eq_ignore_ascii_case("postmaster") {
        return Ok(SmtpCommand::RcptPostmaster);
    }

    let addr = if smtp_utf8 {
        EmailAddress::parse_smtputf8(inner)
    } else {
        EmailAddress::parse(inner)
    }
    .map_err(|_| ParseCommandError::SyntaxError("invalid RCPT TO address"))?;
    Ok(SmtpCommand::RcptTo(ForwardPath::new(addr)))
}

fn strip_angle_brackets(token: &str) -> Option<&str> {
    token.strip_prefix('<')?.strip_suffix('>')
}
