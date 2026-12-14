//! Compile-time SPI plugin registry for statically compiled Rust extensions.
//!
//! In v0.1.0, [`PluginRegistry`] manages statically compiled plugins implementing
//! [`Plugin`], isolating panics during initialization so host supervision remains safe.

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// Errors returned by plugin registration and lifecycle initialization.
#[derive(Debug, thiserror::Error)]
pub enum PluginError {
    /// Attempted to register a plugin whose name is already present.
    #[error("duplicate plugin registered: {name}")]
    DuplicatePlugin {
        /// Conflicting plugin name.
        name: String,
    },

    /// Plugin initialization returned an error.
    #[error("plugin '{name}' failed initialization: {reason}")]
    InitializationFailed {
        /// Name of the failing plugin.
        name: String,
        /// Failure reason.
        reason: String,
    },

    /// Plugin panicked during execution and was caught at the SPI boundary.
    #[error("plugin '{name}' panicked during execution")]
    Panicked {
        /// Name of the panicking plugin.
        name: String,
    },
}

/// Descriptive metadata exported by a [`Plugin`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginMetadata {
    /// Unique plugin identifier.
    pub name: String,
    /// Semantic version string.
    pub version: String,
    /// Declared capability identifiers.
    pub capabilities: Vec<String>,
}

/// Compile-time Service Provider Interface implemented by statically registered plugins.
pub trait Plugin: Send + Sync {
    /// Returns static metadata describing this plugin.
    fn metadata(&self) -> PluginMetadata;

    /// Initializes the plugin.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError`] if initialization fails.
    fn init(&self) -> Result<(), PluginError>;
}

/// Registry holding statically compiled [`Plugin`] implementations.
#[derive(Default)]
pub struct PluginRegistry {
    plugins: HashMap<String, Arc<dyn Plugin>>,
}

impl PluginRegistry {
    /// Creates an empty [`PluginRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            plugins: HashMap::new(),
        }
    }

    /// Registers a [`Plugin`] in the registry.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::DuplicatePlugin`] if a plugin with the same name exists.
    pub fn register(&mut self, plugin: Arc<dyn Plugin>) -> Result<(), PluginError> {
        let name = plugin.metadata().name;
        if self.plugins.contains_key(&name) {
            return Err(PluginError::DuplicatePlugin { name });
        }
        self.plugins.insert(name, plugin);
        Ok(())
    }

    /// Looks up a registered plugin by name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Arc<dyn Plugin>> {
        self.plugins.get(name).cloned()
    }

    /// Returns metadata for all registered plugins sorted by name.
    #[must_use]
    pub fn list(&self) -> Vec<PluginMetadata> {
        let mut items: Vec<PluginMetadata> = self.plugins.values().map(|p| p.metadata()).collect();
        items.sort_by(|a, b| a.name.cmp(&b.name));
        items
    }

    /// Initializes all registered plugins, catching panics at the SPI boundary.
    ///
    /// # Errors
    ///
    /// Returns the first [`PluginError`] encountered.
    pub fn init_all(&self) -> Result<(), PluginError> {
        let mut names: Vec<&String> = self.plugins.keys().collect();
        names.sort();

        for name in names {
            if let Some(plugin) = self.plugins.get(name) {
                let outcome = catch_unwind(AssertUnwindSafe(|| plugin.init()));
                match outcome {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => return Err(err),
                    Err(_) => {
                        return Err(PluginError::Panicked { name: name.clone() });
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SamplePlugin {
        name: &'static str,
        should_panic: bool,
    }

    impl Plugin for SamplePlugin {
        fn metadata(&self) -> PluginMetadata {
            PluginMetadata {
                name: self.name.to_string(),
                version: "0.1.0".to_string(),
                capabilities: vec!["filter".to_string()],
            }
        }

        fn init(&self) -> Result<(), PluginError> {
            assert!(!self.should_panic, "simulated plugin panic");
            Ok(())
        }
    }

    #[test]
    fn registry_registers_lists_and_isolates_panics() -> Result<(), PluginError> {
        let mut reg = PluginRegistry::new();
        reg.register(Arc::new(SamplePlugin {
            name: "alpha",
            should_panic: false,
        }))?;
        assert_eq!(reg.list().len(), 1);
        assert!(reg.get("alpha").is_some());
        reg.init_all()?;

        reg.register(Arc::new(SamplePlugin {
            name: "panicker",
            should_panic: true,
        }))?;
        assert!(matches!(
            reg.init_all(),
            Err(PluginError::Panicked { ref name }) if name == "panicker"
        ));
        Ok(())
    }
}
