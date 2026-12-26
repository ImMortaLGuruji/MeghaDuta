//! Exclusive per-user POP3 mailbox locking (RFC 1939 §4).

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use crate::Pop3Error;

/// Coordinates exclusive POP3 mailbox locks so no two POP3 sessions can open
/// the same user's mailbox concurrently.
#[derive(Debug, Default, Clone)]
pub struct Pop3LockManager {
    active_users: Arc<Mutex<HashSet<String>>>,
}

impl Pop3LockManager {
    /// Creates a new [`Pop3LockManager`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Attempts to acquire an exclusive lock for `user`.
    ///
    /// # Errors
    ///
    /// Returns [`Pop3Error::MailboxLocked`] if another POP3 session holds the lock.
    pub fn try_lock(&self, user: &str) -> Result<Pop3LockGuard, Pop3Error> {
        let key = user.to_ascii_lowercase();
        let mut guard = self
            .active_users
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.insert(key.clone()) {
            return Err(Pop3Error::MailboxLocked {
                user: user.to_string(),
            });
        }
        Ok(Pop3LockGuard {
            user_key: key,
            active_users: Arc::clone(&self.active_users),
        })
    }
}

/// RAII guard that releases the exclusive POP3 mailbox lock on drop.
#[derive(Debug)]
pub struct Pop3LockGuard {
    user_key: String,
    active_users: Arc<Mutex<HashSet<String>>>,
}

impl Drop for Pop3LockGuard {
    fn drop(&mut self) {
        let mut guard = self
            .active_users
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(&self.user_key);
    }
}
