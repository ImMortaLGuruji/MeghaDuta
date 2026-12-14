//! Supervised 10-state lifecycle FSM and dependency-wave startup/shutdown supervisor.
//!
//! Every long-running MeghaDūta subsystem implements [`ManagedService`] and is
//! coordinated by [`LifecycleSupervisor`] using topological dependency waves
//! for startup and reverse-wave graceful shutdown with a bounded [`DrainTimeout`].

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::RwLock;

/// Default bounded drain timeout (30 seconds) enforced during reverse-wave shutdown.
pub const DEFAULT_DRAIN_TIMEOUT_SECS: u64 = 30;

/// Errors returned by lifecycle state transitions and supervision.
#[derive(Debug, thiserror::Error)]
pub enum LifecycleError {
    /// Attempted an illegal transition between [`ServiceState`] variants.
    #[error("invalid lifecycle state transition from {from:?} to {to:?}")]
    InvalidTransition {
        /// Current service state.
        from: ServiceState,
        /// Attempted target state.
        to: ServiceState,
    },

    /// A service was registered more than once with the same name.
    #[error("duplicate managed service registered: {name}")]
    DuplicateService {
        /// Name of the duplicate service.
        name: String,
    },

    /// A service declared a dependency that has not been registered.
    #[error("service '{service}' depends on unregistered service '{dependency}'")]
    MissingDependency {
        /// Name of the dependent service.
        service: String,
        /// Name of the missing dependency.
        dependency: String,
    },

    /// A cycle was detected in the service dependency graph.
    #[error("cyclic dependency detected involving service '{service}'")]
    CyclicDependency {
        /// Service involved in the cycle.
        service: String,
    },

    /// A managed service failed during a lifecycle phase.
    #[error("service '{service}' failed during {phase}: {reason}")]
    ServiceFailure {
        /// Name of the failing service.
        service: String,
        /// Lifecycle phase (`configure`, `validate`, `init`, `start`, or `stop`).
        phase: &'static str,
        /// Human-readable failure reason.
        reason: String,
    },

    /// A service exceeded the bounded [`DrainTimeout`] during shutdown.
    #[error("service '{service}' exceeded drain timeout of {timeout:?} during shutdown")]
    DrainTimeoutExceeded {
        /// Name of the service that timed out.
        service: String,
        /// Configured drain timeout duration.
        timeout: Duration,
    },
}

/// The 10-state lifecycle finite state machine for a [`ManagedService`].
///
/// Services MUST transition sequentially along the happy path:
/// `Discovered` -> `Registered` -> `Configured` -> `Validated` -> `Initialized`
/// -> `Running` -> `Stopping` -> `Stopped`, with `Degraded` and terminal
/// `Failed` reachable from active/transitioning states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServiceState {
    /// Service discovered at composition time.
    Discovered,
    /// Registered with the [`LifecycleSupervisor`].
    Registered,
    /// Configuration applied.
    Configured,
    /// Configuration and preconditions validated.
    Validated,
    /// Resources allocated (sockets, pools, handles) without serving traffic yet.
    Initialized,
    /// Actively serving requests.
    Running,
    /// Serving with reduced capability or transient dependency issues.
    Degraded,
    /// Draining in-flight work prior to exit.
    Stopping,
    /// Cleanly stopped and resources released.
    Stopped,
    /// Terminal error state after an unrecoverable failure.
    Failed,
}

impl ServiceState {
    /// Returns `true` if transitioning from `self` to `next` is permitted by the FSM.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Discovered, Self::Registered)
                | (Self::Registered, Self::Configured)
                | (Self::Configured, Self::Validated)
                | (Self::Validated, Self::Initialized)
                | (Self::Initialized, Self::Running)
                | (Self::Running, Self::Degraded | Self::Stopping)
                | (Self::Degraded, Self::Running | Self::Stopping)
                | (Self::Stopping, Self::Stopped)
                | (
                    Self::Discovered
                        | Self::Registered
                        | Self::Configured
                        | Self::Validated
                        | Self::Initialized
                        | Self::Running
                        | Self::Degraded
                        | Self::Stopping,
                    Self::Failed
                )
        )
    }

    /// Validates and returns `next` if the transition is legal.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::InvalidTransition`] if skipping or reversing states.
    pub const fn transition(self, next: Self) -> Result<Self, LifecycleError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(LifecycleError::InvalidTransition {
                from: self,
                to: next,
            })
        }
    }
}

/// Bounded drain timeout enforced during reverse-wave shutdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrainTimeout(Duration);

impl DrainTimeout {
    /// Creates a new [`DrainTimeout`] from a non-zero duration.
    #[must_use]
    pub const fn new(duration: Duration) -> Self {
        Self(duration)
    }

    /// Returns the underlying [`Duration`].
    #[must_use]
    pub const fn as_duration(self) -> Duration {
        self.0
    }
}

impl Default for DrainTimeout {
    fn default() -> Self {
        Self(Duration::from_secs(DEFAULT_DRAIN_TIMEOUT_SECS))
    }
}

/// Contract implemented by all supervised long-running MeghaDūta subsystems.
#[async_trait]
pub trait ManagedService: Send + Sync {
    /// Unique identifier for this service within the supervisor.
    fn name(&self) -> &'static str;

    /// Names of services that must be running before this service starts.
    fn dependencies(&self) -> &[&'static str] {
        &[]
    }

    /// Returns the current [`ServiceState`] of this service.
    async fn state(&self) -> ServiceState;

    /// Applies configuration (`Registered` -> `Configured`).
    async fn configure(&self) -> Result<(), LifecycleError>;

    /// Validates configuration and preconditions (`Configured` -> `Validated`).
    async fn validate(&self) -> Result<(), LifecycleError>;

    /// Initializes internal resources (`Validated` -> `Initialized`).
    async fn init(&self) -> Result<(), LifecycleError>;

    /// Begins serving (`Initialized` -> `Running`).
    async fn start(&self) -> Result<(), LifecycleError>;

    /// Gracefully drains and releases resources (`Running`/`Degraded` -> `Stopping` -> `Stopped`).
    async fn stop(&self) -> Result<(), LifecycleError>;
}

struct RegisteredEntry {
    service: Arc<dyn ManagedService>,
    state: RwLock<ServiceState>,
}

/// Supervises [`ManagedService`] instances across dependency-ordered startup waves
/// and reverse-wave graceful shutdown.
pub struct LifecycleSupervisor {
    services: HashMap<String, RegisteredEntry>,
    drain_timeout: DrainTimeout,
}

impl LifecycleSupervisor {
    /// Creates a new supervisor with the default 30-second [`DrainTimeout`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            services: HashMap::new(),
            drain_timeout: DrainTimeout::default(),
        }
    }

    /// Creates a new supervisor with an explicit [`DrainTimeout`].
    #[must_use]
    pub fn with_drain_timeout(drain_timeout: DrainTimeout) -> Self {
        Self {
            services: HashMap::new(),
            drain_timeout,
        }
    }

    /// Registers a [`ManagedService`] in `Registered` state.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::DuplicateService`] if a service with the same name
    /// is already registered.
    pub fn register(&mut self, service: Arc<dyn ManagedService>) -> Result<(), LifecycleError> {
        let name = service.name().to_string();
        if self.services.contains_key(&name) {
            return Err(LifecycleError::DuplicateService { name });
        }
        self.services.insert(
            name,
            RegisteredEntry {
                service,
                state: RwLock::new(ServiceState::Registered),
            },
        );
        Ok(())
    }

    /// Computes topological startup waves where each wave's dependencies appear in earlier waves.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::MissingDependency`] or [`LifecycleError::CyclicDependency`]
    /// if the dependency graph is invalid.
    pub fn compute_waves(&self) -> Result<Vec<Vec<String>>, LifecycleError> {
        let mut in_degree: HashMap<String, usize> = HashMap::new();
        let mut dependents: HashMap<String, Vec<String>> = HashMap::new();

        for (name, entry) in &self.services {
            in_degree.entry(name.clone()).or_insert(0);
            for &dep in entry.service.dependencies() {
                if !self.services.contains_key(dep) {
                    return Err(LifecycleError::MissingDependency {
                        service: name.clone(),
                        dependency: dep.to_string(),
                    });
                }
                *in_degree.entry(name.clone()).or_insert(0) += 1;
                dependents
                    .entry(dep.to_string())
                    .or_default()
                    .push(name.clone());
            }
        }

        let mut queue: VecDeque<String> = in_degree
            .iter()
            .filter_map(|(name, &deg)| if deg == 0 { Some(name.clone()) } else { None })
            .collect();

        let mut waves = Vec::new();
        let mut visited = HashSet::new();

        while !queue.is_empty() {
            let mut wave: Vec<String> = queue.drain(..).collect();
            wave.sort();
            for name in &wave {
                visited.insert(name.clone());
                if let Some(children) = dependents.get(name) {
                    for child in children {
                        if let Some(deg) = in_degree.get_mut(child) {
                            *deg -= 1;
                            if *deg == 0 {
                                queue.push_back(child.clone());
                            }
                        }
                    }
                }
            }
            waves.push(wave);
        }

        if visited.len() != self.services.len() {
            let cycle_member = self
                .services
                .keys()
                .find(|k| !visited.contains(*k))
                .cloned()
                .unwrap_or_default();
            return Err(LifecycleError::CyclicDependency {
                service: cycle_member,
            });
        }

        Ok(waves)
    }

    /// Transitions all registered services sequentially through `Configured` -> `Validated`
    /// -> `Initialized` -> `Running` in topological wave order.
    ///
    /// # Errors
    ///
    /// Returns the first [`LifecycleError`] encountered and marks the failing service `Failed`.
    pub async fn start_all(&self) -> Result<Vec<Vec<String>>, LifecycleError> {
        let waves = self.compute_waves()?;

        for wave in &waves {
            for name in wave {
                let entry =
                    self.services
                        .get(name)
                        .ok_or_else(|| LifecycleError::MissingDependency {
                            service: name.clone(),
                            dependency: name.clone(),
                        })?;

                self.advance(entry, ServiceState::Configured).await?;
                if let Err(err) = entry.service.configure().await {
                    self.mark_failed(entry).await;
                    return Err(err);
                }

                self.advance(entry, ServiceState::Validated).await?;
                if let Err(err) = entry.service.validate().await {
                    self.mark_failed(entry).await;
                    return Err(err);
                }

                self.advance(entry, ServiceState::Initialized).await?;
                if let Err(err) = entry.service.init().await {
                    self.mark_failed(entry).await;
                    return Err(err);
                }

                self.advance(entry, ServiceState::Running).await?;
                if let Err(err) = entry.service.start().await {
                    self.mark_failed(entry).await;
                    return Err(err);
                }
            }
        }

        Ok(waves)
    }

    /// Gracefully stops all running services in reverse wave order, enforcing [`DrainTimeout`].
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::DrainTimeoutExceeded`] or [`LifecycleError::ServiceFailure`]
    /// if a service fails to drain cleanly within the timeout.
    pub async fn stop_all(&self) -> Result<(), LifecycleError> {
        let mut waves = self.compute_waves()?;
        waves.reverse();

        for wave in waves {
            for name in wave {
                let Some(entry) = self.services.get(&name) else {
                    continue;
                };
                let current = *entry.state.read().await;
                if !matches!(current, ServiceState::Running | ServiceState::Degraded) {
                    continue;
                }
                self.advance(entry, ServiceState::Stopping).await?;
                match tokio::time::timeout(self.drain_timeout.as_duration(), entry.service.stop())
                    .await
                {
                    Ok(Ok(())) => {
                        self.advance(entry, ServiceState::Stopped).await?;
                    }
                    Ok(Err(err)) => {
                        self.mark_failed(entry).await;
                        return Err(err);
                    }
                    Err(_) => {
                        self.mark_failed(entry).await;
                        return Err(LifecycleError::DrainTimeoutExceeded {
                            service: name,
                            timeout: self.drain_timeout.as_duration(),
                        });
                    }
                }
            }
        }

        Ok(())
    }

    /// Returns the supervisor-tracked [`ServiceState`] for a registered service.
    pub async fn service_state(&self, name: &str) -> Option<ServiceState> {
        match self.services.get(name) {
            Some(entry) => Some(*entry.state.read().await),
            None => None,
        }
    }

    async fn advance(
        &self,
        entry: &RegisteredEntry,
        next: ServiceState,
    ) -> Result<(), LifecycleError> {
        let mut guard = entry.state.write().await;
        let transitioned = guard.transition(next)?;
        *guard = transitioned;
        Ok(())
    }

    async fn mark_failed(&self, entry: &RegisteredEntry) {
        let mut guard = entry.state.write().await;
        if let Ok(failed) = guard.transition(ServiceState::Failed) {
            *guard = failed;
        }
    }
}

impl Default for LifecycleSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::Mutex;

    struct MockService {
        name: &'static str,
        deps: &'static [&'static str],
        state: RwLock<ServiceState>,
        log: Arc<Mutex<Vec<String>>>,
        stop_delay: Duration,
    }

    impl MockService {
        fn new(
            name: &'static str,
            deps: &'static [&'static str],
            log: Arc<Mutex<Vec<String>>>,
        ) -> Arc<Self> {
            Arc::new(Self {
                name,
                deps,
                state: RwLock::new(ServiceState::Registered),
                log,
                stop_delay: Duration::ZERO,
            })
        }
    }

    #[async_trait]
    impl ManagedService for MockService {
        fn name(&self) -> &'static str {
            self.name
        }

        fn dependencies(&self) -> &[&'static str] {
            self.deps
        }

        async fn state(&self) -> ServiceState {
            *self.state.read().await
        }

        async fn configure(&self) -> Result<(), LifecycleError> {
            *self.state.write().await = ServiceState::Configured;
            Ok(())
        }

        async fn validate(&self) -> Result<(), LifecycleError> {
            *self.state.write().await = ServiceState::Validated;
            Ok(())
        }

        async fn init(&self) -> Result<(), LifecycleError> {
            *self.state.write().await = ServiceState::Initialized;
            Ok(())
        }

        async fn start(&self) -> Result<(), LifecycleError> {
            *self.state.write().await = ServiceState::Running;
            self.log.lock().await.push(format!("start:{}", self.name));
            Ok(())
        }

        async fn stop(&self) -> Result<(), LifecycleError> {
            if !self.stop_delay.is_zero() {
                tokio::time::sleep(self.stop_delay).await;
            }
            *self.state.write().await = ServiceState::Stopped;
            self.log.lock().await.push(format!("stop:{}", self.name));
            Ok(())
        }
    }

    #[test]
    fn fsm_rejects_skipped_states() {
        assert!(ServiceState::Discovered
            .transition(ServiceState::Running)
            .is_err());
        assert!(ServiceState::Stopped
            .transition(ServiceState::Running)
            .is_err());
        assert_eq!(
            ServiceState::Discovered
                .transition(ServiceState::Registered)
                .ok(),
            Some(ServiceState::Registered)
        );
    }

    #[tokio::test]
    async fn supervisor_starts_and_stops_in_reverse_waves() -> Result<(), LifecycleError> {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sup = LifecycleSupervisor::new();
        sup.register(MockService::new("db", &[], Arc::clone(&log)))?;
        sup.register(MockService::new("queue", &["db"], Arc::clone(&log)))?;
        sup.register(MockService::new("smtp", &["queue"], Arc::clone(&log)))?;

        let waves = sup.start_all().await?;
        assert_eq!(waves, vec![vec!["db"], vec!["queue"], vec!["smtp"]]);
        assert_eq!(sup.service_state("smtp").await, Some(ServiceState::Running));

        sup.stop_all().await?;
        assert_eq!(sup.service_state("db").await, Some(ServiceState::Stopped));

        let events = log.lock().await.clone();
        assert_eq!(
            events,
            vec![
                "start:db",
                "start:queue",
                "start:smtp",
                "stop:smtp",
                "stop:queue",
                "stop:db"
            ]
        );
        Ok(())
    }

    #[tokio::test]
    async fn supervisor_enforces_drain_timeout() -> Result<(), LifecycleError> {
        let log = Arc::new(Mutex::new(Vec::new()));
        let slow = Arc::new(MockService {
            name: "slow",
            deps: &[],
            state: RwLock::new(ServiceState::Registered),
            log,
            stop_delay: Duration::from_millis(200),
        });
        let mut sup =
            LifecycleSupervisor::with_drain_timeout(DrainTimeout::new(Duration::from_millis(20)));
        sup.register(slow)?;
        sup.start_all().await?;
        let res = sup.stop_all().await;
        assert!(matches!(
            res,
            Err(LifecycleError::DrainTimeoutExceeded { .. })
        ));
        assert_eq!(sup.service_state("slow").await, Some(ServiceState::Failed));
        Ok(())
    }

    #[test]
    fn supervisor_detects_cycles() -> Result<(), LifecycleError> {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut sup = LifecycleSupervisor::new();
        sup.register(MockService::new("a", &["b"], Arc::clone(&log)))?;
        sup.register(MockService::new("b", &["a"], log))?;
        assert!(matches!(
            sup.compute_waves(),
            Err(LifecycleError::CyclicDependency { .. })
        ));
        Ok(())
    }
}
