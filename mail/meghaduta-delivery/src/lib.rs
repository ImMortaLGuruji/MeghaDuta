//! Outbound MTA relay engine, MX delivery planning, retry backoff, and RFC 3464 DSN generation.

/// Placeholder error type for $(System.Collections.Hashtable.name).
#[derive(Debug, thiserror::Error)]
pub enum MeghadutaDeliveryError {
    /// Operation not yet implemented in this scaffolded crate.
    #[error("not yet implemented")]
    Unimplemented,
}

/// Returns the crate identifier for smoke testing.
pub fn crate_name() -> &'static str {
    "meghaduta-delivery"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smoke_test() {
        assert_eq!(crate_name(), "meghaduta-delivery");
    }
}
