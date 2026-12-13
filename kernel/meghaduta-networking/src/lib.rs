//! TCP listener abstraction, per-IP/global connection limits, and rustls TLS negotiation.

/// Placeholder error type for $(System.Collections.Hashtable.name).
#[derive(Debug, thiserror::Error)]
pub enum MeghadutaNetworkingError {
    /// Operation not yet implemented in this scaffolded crate.
    #[error("not yet implemented")]
    Unimplemented,
}

/// Returns the crate identifier for smoke testing.
pub fn crate_name() -> &'static str {
    "meghaduta-networking"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smoke_test() {
        assert_eq!(crate_name(), "meghaduta-networking");
    }
}
