//! RFC 5321/6409 SMTP server state machine, STARTTLS, SASL AUTH, and Two-Phase Ingress.

/// Placeholder error type for $(System.Collections.Hashtable.name).
#[derive(Debug, thiserror::Error)]
pub enum MeghadutaSmtpError {
    /// Operation not yet implemented in this scaffolded crate.
    #[error("not yet implemented")]
    Unimplemented,
}

/// Returns the crate identifier for smoke testing.
pub fn crate_name() -> &'static str {
    "meghaduta-smtp"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smoke_test() {
        assert_eq!(crate_name(), "meghaduta-smtp");
    }
}
