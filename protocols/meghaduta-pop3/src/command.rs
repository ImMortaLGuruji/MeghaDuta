//! RFC 1939 POP3 command parser.

use secrecy::SecretString;

/// Supported RFC 1939 / RFC 2449 POP3 commands.
#[derive(Debug)]
pub enum Pop3Command {
    /// `USER <name>`
    User(String),
    /// `PASS <secret>`
    Pass(SecretString),
    /// `STAT`
    Stat,
    /// `LIST [msg]`
    List(Option<usize>),
    /// `RETR <msg>`
    Retr(usize),
    /// `DELE <msg>`
    Dele(usize),
    /// `NOOP`
    Noop,
    /// `RSET`
    Rset,
    /// `UIDL [msg]`
    Uidl(Option<usize>),
    /// `TOP <msg> <lines>` (RFC 1939 §7)
    Top(usize, usize),
    /// `STLS` (RFC 2595)
    Stls,
    /// `CAPA`
    Capa,
    /// `QUIT`
    Quit,
}

/// Command parsing error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsePop3Error {
    /// Unknown verb or invalid argument.
    Syntax(&'static str),
}

impl Pop3Command {
    /// Parses a single POP3 command line.
    ///
    /// # Errors
    ///
    /// Returns [`ParsePop3Error::Syntax`] if the verb or numeric argument is invalid.
    pub fn parse(line: &str) -> Result<Self, ParsePop3Error> {
        let trimmed = line.trim();
        let (verb_raw, arg_raw) = match trimmed.split_once(' ') {
            Some((v, a)) => (v, a.trim()),
            None => (trimmed, ""),
        };
        match verb_raw.to_ascii_uppercase().as_str() {
            "USER" => {
                if arg_raw.is_empty() {
                    return Err(ParsePop3Error::Syntax("USER requires username"));
                }
                Ok(Self::User(arg_raw.to_string()))
            }
            "PASS" => {
                if arg_raw.is_empty() {
                    return Err(ParsePop3Error::Syntax("PASS requires password"));
                }
                Ok(Self::Pass(SecretString::from(arg_raw.to_string())))
            }
            "STAT" => Ok(Self::Stat),
            "LIST" => {
                if arg_raw.is_empty() {
                    Ok(Self::List(None))
                } else {
                    let n = arg_raw
                        .parse::<usize>()
                        .ok()
                        .filter(|&v| v > 0)
                        .ok_or(ParsePop3Error::Syntax("invalid message number"))?;
                    Ok(Self::List(Some(n)))
                }
            }
            "RETR" => {
                let n = arg_raw.parse::<usize>().ok().filter(|&v| v > 0).ok_or(
                    ParsePop3Error::Syntax("RETR requires positive message number"),
                )?;
                Ok(Self::Retr(n))
            }
            "DELE" => {
                let n = arg_raw.parse::<usize>().ok().filter(|&v| v > 0).ok_or(
                    ParsePop3Error::Syntax("DELE requires positive message number"),
                )?;
                Ok(Self::Dele(n))
            }
            "NOOP" => Ok(Self::Noop),
            "RSET" => Ok(Self::Rset),
            "UIDL" => {
                if arg_raw.is_empty() {
                    Ok(Self::Uidl(None))
                } else {
                    let n = arg_raw
                        .parse::<usize>()
                        .ok()
                        .filter(|&v| v > 0)
                        .ok_or(ParsePop3Error::Syntax("invalid message number"))?;
                    Ok(Self::Uidl(Some(n)))
                }
            }
            "TOP" => {
                let (m_str, n_str) = arg_raw.split_once(' ').ok_or(ParsePop3Error::Syntax(
                    "TOP requires message number and line count",
                ))?;
                let msg = m_str
                    .trim()
                    .parse::<usize>()
                    .ok()
                    .filter(|&v| v > 0)
                    .ok_or(ParsePop3Error::Syntax(
                        "TOP requires positive message number",
                    ))?;
                let lines = n_str
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| ParsePop3Error::Syntax("TOP requires non-negative line count"))?;
                Ok(Self::Top(msg, lines))
            }
            "STLS" => {
                if !arg_raw.is_empty() {
                    return Err(ParsePop3Error::Syntax("STLS takes no arguments"));
                }
                Ok(Self::Stls)
            }
            "CAPA" => Ok(Self::Capa),
            "QUIT" => Ok(Self::Quit),
            _ => Err(ParsePop3Error::Syntax("unknown POP3 command")),
        }
    }
}
