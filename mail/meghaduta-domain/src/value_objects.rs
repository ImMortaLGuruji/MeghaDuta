//! "Parse, Don't Validate" domain value objects.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::DomainError;

/// Maximum local-part length per RFC 5321 §4.5.3.1.1.
pub const MAX_LOCAL_PART_LEN: usize = 64;
/// Maximum domain length per RFC 5321 §4.5.3.1.2 / RFC 1035.
pub const MAX_DOMAIN_LEN: usize = 253;

/// Validated DNS hostname (e.g., `mx1.example.com`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Hostname(String);

impl Hostname {
    /// Parses and validates a DNS hostname.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidHostname`] if empty, longer than 253 octets,
    /// or containing invalid label characters.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let trimmed = raw.strip_suffix('.').unwrap_or(raw);
        if trimmed.is_empty() || trimmed.len() > MAX_DOMAIN_LEN {
            return Err(DomainError::InvalidHostname {
                input: raw.to_string(),
                reason: "hostname length must be 1..=253 octets",
            });
        }
        for label in trimmed.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(DomainError::InvalidHostname {
                    input: raw.to_string(),
                    reason: "each DNS label must be 1..=63 octets",
                });
            }
            if label.starts_with('-') || label.ends_with('-') {
                return Err(DomainError::InvalidHostname {
                    input: raw.to_string(),
                    reason: "DNS labels must not start or end with '-'",
                });
            }
            if !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(DomainError::InvalidHostname {
                    input: raw.to_string(),
                    reason: "DNS labels may only contain ASCII alphanumeric or '-'",
                });
            }
        }
        Ok(Self(trimmed.to_ascii_lowercase()))
    }

    /// Parses and validates a DNS name permitting leading `_` service labels
    /// (required for `_dmarc.<domain>` and `<selector>._domainkey.<domain>` TXT queries).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidHostname`] if empty, longer than 253 octets,
    /// or containing invalid label characters.
    pub fn parse_dns_record_name(raw: &str) -> Result<Self, DomainError> {
        let trimmed = raw.strip_suffix('.').unwrap_or(raw);
        if trimmed.is_empty() || trimmed.len() > MAX_DOMAIN_LEN {
            return Err(DomainError::InvalidHostname {
                input: raw.to_string(),
                reason: "DNS record name length must be 1..=253 octets",
            });
        }
        for label in trimmed.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(DomainError::InvalidHostname {
                    input: raw.to_string(),
                    reason: "each DNS label must be 1..=63 octets",
                });
            }
            if label.starts_with('-') || label.ends_with('-') {
                return Err(DomainError::InvalidHostname {
                    input: raw.to_string(),
                    reason: "DNS labels must not start or end with '-'",
                });
            }
            if !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(DomainError::InvalidHostname {
                    input: raw.to_string(),
                    reason: "DNS record labels may only contain ASCII alphanumeric, '-', or '_'",
                });
            }
        }
        Ok(Self(trimmed.to_ascii_lowercase()))
    }

    /// Returns the normalized lowercase hostname string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Hostname {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Validated email address (`local_part@domain`) enforcing RFC 5321 bounds.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EmailAddress {
    local_part: String,
    domain: String,
}

impl EmailAddress {
    /// Parses an email address into a validated [`EmailAddress`].
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidEmailAddress`] if syntax or RFC 5321 bounds fail.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(DomainError::InvalidEmailAddress {
                input: raw.to_string(),
                reason: "whitespace and control characters are prohibited",
            });
        }
        let Some((local, domain_raw)) = raw.rsplit_once('@') else {
            return Err(DomainError::InvalidEmailAddress {
                input: raw.to_string(),
                reason: "missing '@' separator",
            });
        };
        if local.is_empty() || local.len() > MAX_LOCAL_PART_LEN {
            return Err(DomainError::InvalidEmailAddress {
                input: raw.to_string(),
                reason: "local-part length must be 1..=64 octets",
            });
        }
        if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
            return Err(DomainError::InvalidEmailAddress {
                input: raw.to_string(),
                reason: "local-part must not have leading, trailing, or consecutive dots",
            });
        }
        if local
            .bytes()
            .any(|b| matches!(b, b'@' | b'<' | b'>' | b'/' | b'\\' | b'"' | b',' | b';'))
        {
            return Err(DomainError::InvalidEmailAddress {
                input: raw.to_string(),
                reason: "local-part contains prohibited delimiter or path character",
            });
        }
        let domain = Hostname::parse(domain_raw).map_err(|_| DomainError::InvalidEmailAddress {
            input: raw.to_string(),
            reason: "invalid domain part",
        })?;
        Ok(Self {
            local_part: local.to_string(),
            domain: domain.as_str().to_string(),
        })
    }

    /// Parses an internationalized email address when `SMTPUTF8` (RFC 6531 / RFC 6532)
    /// is negotiated. Allows UTF-8 local-parts and normalizes IDN domains to ASCII
    /// punycode via UTS #46 (`idna`).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidEmailAddress`] if syntax, control-char, or IDNA rules fail.
    pub fn parse_smtputf8(raw: &str) -> Result<Self, DomainError> {
        if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(DomainError::InvalidEmailAddress {
                input: raw.to_string(),
                reason: "whitespace and control characters are prohibited",
            });
        }
        let Some((local, domain_raw)) = raw.rsplit_once('@') else {
            return Err(DomainError::InvalidEmailAddress {
                input: raw.to_string(),
                reason: "missing '@' separator",
            });
        };
        if local.is_empty() || local.chars().count() > MAX_LOCAL_PART_LEN || local.len() > 255 {
            return Err(DomainError::InvalidEmailAddress {
                input: raw.to_string(),
                reason: "SMTPUTF8 local-part length out of bounds",
            });
        }
        if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
            return Err(DomainError::InvalidEmailAddress {
                input: raw.to_string(),
                reason: "local-part must not have leading, trailing, or consecutive dots",
            });
        }
        if local
            .chars()
            .any(|c| matches!(c, '@' | '<' | '>' | '/' | '\\' | '"' | ',' | ';'))
        {
            return Err(DomainError::InvalidEmailAddress {
                input: raw.to_string(),
                reason: "local-part contains prohibited delimiter or path character",
            });
        }
        let ascii_domain =
            idna::domain_to_ascii(domain_raw).map_err(|_| DomainError::InvalidEmailAddress {
                input: raw.to_string(),
                reason: "invalid internationalized domain name (IDNA)",
            })?;
        let domain =
            Hostname::parse(&ascii_domain).map_err(|_| DomainError::InvalidEmailAddress {
                input: raw.to_string(),
                reason: "invalid domain part after IDNA normalization",
            })?;
        Ok(Self {
            local_part: local.to_string(),
            domain: domain.as_str().to_string(),
        })
    }

    /// Returns `true` if the local-part mixes ASCII Latin letters with Cyrillic
    /// or Greek letters (a common phishing homograph heuristic).
    #[must_use]
    pub fn is_mixed_script_homograph(&self) -> bool {
        let mut has_latin = false;
        let mut has_cyrillic = false;
        let mut has_greek = false;
        for ch in self.local_part.chars() {
            let code = u32::from(ch);
            if ch.is_ascii_alphabetic() {
                has_latin = true;
            } else if (0x0400..=0x04FF).contains(&code) {
                has_cyrillic = true;
            } else if (0x0370..=0x03FF).contains(&code) {
                has_greek = true;
            }
        }
        has_latin && (has_cyrillic || has_greek)
    }

    /// Returns the local-part (before `@`).
    #[must_use]
    pub fn local_part(&self) -> &str {
        &self.local_part
    }

    /// Returns the normalized lowercase domain (after `@`).
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }
}

impl fmt::Display for EmailAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.local_part, self.domain)
    }
}

/// SMTP `MAIL FROM` reverse-path (supports null sender `<>` for bounces per RFC 5321).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ReversePath {
    /// Null reverse-path `<>` used for DSNs / bounce messages.
    Null,
    /// Concrete sender [`EmailAddress`].
    Address(EmailAddress),
}

impl fmt::Display for ReversePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => write!(f, "<>"),
            Self::Address(addr) => write!(f, "<{addr}>"),
        }
    }
}

/// SMTP `RCPT TO` forward-path recipient.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ForwardPath(EmailAddress);

impl ForwardPath {
    /// Wraps a validated [`EmailAddress`] as a [`ForwardPath`].
    #[must_use]
    pub const fn new(address: EmailAddress) -> Self {
        Self(address)
    }

    /// Returns a reference to the underlying [`EmailAddress`].
    #[must_use]
    pub const fn address(&self) -> &EmailAddress {
        &self.0
    }
}

impl fmt::Display for ForwardPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{}>", self.0)
    }
}
