//! Platform cryptographic policies, Argon2id password hashing, and secret zeroization.

/// Placeholder error type for $(System.Collections.Hashtable.name).
#[derive(Debug, thiserror::Error)]
pub enum MeghadutaSecurityError {
    /// Operation not yet implemented in this scaffolded crate.
    #[error("not yet implemented")]
    Unimplemented,
}

/// Returns the crate identifier for smoke testing.
pub fn crate_name() -> &'static str {
    "meghaduta-security"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smoke_test() {
        assert_eq!(crate_name(), "meghaduta-security");
    }
}
