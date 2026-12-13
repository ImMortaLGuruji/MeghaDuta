//! POSIX atomic Maildir++ storage adapter, sidecar metadata, and filesystem queue/delivery repos.

/// Placeholder error type for $(System.Collections.Hashtable.name).
#[derive(Debug, thiserror::Error)]
pub enum MeghadutaStorageMaildirError {
    /// Operation not yet implemented in this scaffolded crate.
    #[error("not yet implemented")]
    Unimplemented,
}

/// Returns the crate identifier for smoke testing.
pub fn crate_name() -> &'static str {
    "meghaduta-storage-maildir"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smoke_test() {
        assert_eq!(crate_name(), "meghaduta-storage-maildir");
    }
}
