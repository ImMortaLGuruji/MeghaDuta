//! Pipeline execution engine (sequential topological executor in v0.1.0; DAG-ready).
//!
//! Per ADR-006, tasks declare their dependencies declaratively. In v0.1.0,
//! [`SequentialExecutor`] runs tasks deterministically in topological order,
//! while [`DagScheduler`] exposes wave-partitioned execution plans ready for
//! future parallel wave dispatch.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use async_trait::async_trait;

/// Errors returned by task registration, topological compilation, and execution.
#[derive(Debug, thiserror::Error)]
pub enum SchedulerError {
    /// A task was registered more than once with the same identifier.
    #[error("duplicate schedulable task id: {id}")]
    DuplicateTask {
        /// Conflicting task identifier.
        id: String,
    },

    /// A task declared a dependency on an unregistered task.
    #[error("task '{task}' depends on unregistered task '{dependency}'")]
    MissingDependency {
        /// Dependent task identifier.
        task: String,
        /// Missing dependency identifier.
        dependency: String,
    },

    /// A cycle was detected while compiling the execution DAG.
    #[error("cyclic dependency detected in task graph involving '{task}'")]
    CyclicDependency {
        /// Task involved in the cycle.
        task: String,
    },

    /// A task failed during execution.
    #[error("task '{task}' failed: {reason}")]
    TaskFailed {
        /// Failing task identifier.
        task: String,
        /// Failure explanation.
        reason: String,
    },
}

/// Declarative unit of work scheduled by [`SequentialExecutor`] or [`DagScheduler`].
#[async_trait]
pub trait SchedulableTask<Ctx: Send + Sync, Out: Send + Sync>: Send + Sync {
    /// Unique identifier for this task.
    fn id(&self) -> &'static str;

    /// Identifiers of tasks that must complete before this task runs.
    fn dependencies(&self) -> &[&'static str] {
        &[]
    }

    /// Executes the task against an immutable shared context.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if execution fails.
    async fn execute(&self, ctx: &Ctx) -> Result<Out, SchedulerError>;
}

/// Deterministic sequential executor running [`SchedulableTask`]s in topological order.
pub struct SequentialExecutor<Ctx, Out> {
    tasks: HashMap<String, Arc<dyn SchedulableTask<Ctx, Out>>>,
}

impl<Ctx: Send + Sync, Out: Send + Sync> SequentialExecutor<Ctx, Out> {
    /// Creates an empty [`SequentialExecutor`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            tasks: HashMap::new(),
        }
    }

    /// Registers a task with the executor.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::DuplicateTask`] if `task.id()` is already registered.
    pub fn register(
        &mut self,
        task: Arc<dyn SchedulableTask<Ctx, Out>>,
    ) -> Result<(), SchedulerError> {
        let id = task.id().to_string();
        if self.tasks.contains_key(&id) {
            return Err(SchedulerError::DuplicateTask { id });
        }
        self.tasks.insert(id, task);
        Ok(())
    }

    /// Compiles a deterministic topological wave plan from the registered tasks.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::MissingDependency`] or [`SchedulerError::CyclicDependency`]
    /// if the dependency graph is invalid.
    pub fn compile_waves(&self) -> Result<Vec<Vec<String>>, SchedulerError> {
        let mut in_degree: HashMap<String, usize> = HashMap::new();
        let mut dependents: HashMap<String, Vec<String>> = HashMap::new();

        for (id, task) in &self.tasks {
            in_degree.entry(id.clone()).or_insert(0);
            for &dep in task.dependencies() {
                if !self.tasks.contains_key(dep) {
                    return Err(SchedulerError::MissingDependency {
                        task: id.clone(),
                        dependency: dep.to_string(),
                    });
                }
                *in_degree.entry(id.clone()).or_insert(0) += 1;
                dependents
                    .entry(dep.to_string())
                    .or_default()
                    .push(id.clone());
            }
        }

        let mut ready: VecDeque<String> = in_degree
            .iter()
            .filter_map(|(id, &deg)| if deg == 0 { Some(id.clone()) } else { None })
            .collect();

        let mut waves = Vec::new();
        let mut visited = HashSet::new();

        while !ready.is_empty() {
            let mut wave: Vec<String> = ready.drain(..).collect();
            wave.sort();
            for id in &wave {
                visited.insert(id.clone());
                if let Some(children) = dependents.get(id) {
                    for child in children {
                        if let Some(deg) = in_degree.get_mut(child) {
                            *deg -= 1;
                            if *deg == 0 {
                                ready.push_back(child.clone());
                            }
                        }
                    }
                }
            }
            waves.push(wave);
        }

        if visited.len() != self.tasks.len() {
            let cycle_task = self
                .tasks
                .keys()
                .find(|k| !visited.contains(*k))
                .cloned()
                .unwrap_or_default();
            return Err(SchedulerError::CyclicDependency { task: cycle_task });
        }

        Ok(waves)
    }

    /// Executes all registered tasks sequentially in topological wave order.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if graph compilation or any task fails.
    pub async fn run(&self, ctx: &Ctx) -> Result<Vec<(String, Out)>, SchedulerError> {
        let waves = self.compile_waves()?;
        let mut outputs = Vec::with_capacity(self.tasks.len());

        for wave in waves {
            for id in wave {
                let task =
                    self.tasks
                        .get(&id)
                        .ok_or_else(|| SchedulerError::MissingDependency {
                            task: id.clone(),
                            dependency: id.clone(),
                        })?;
                let out = task.execute(ctx).await?;
                outputs.push((id, out));
            }
        }

        Ok(outputs)
    }
}

impl<Ctx: Send + Sync, Out: Send + Sync> Default for SequentialExecutor<Ctx, Out> {
    fn default() -> Self {
        Self::new()
    }
}

/// DAG-structured scheduler wrapping [`SequentialExecutor`] in v0.1.0 MVP
/// and exposing wave compilation for future parallel wave dispatch.
pub struct DagScheduler<Ctx, Out> {
    inner: SequentialExecutor<Ctx, Out>,
}

impl<Ctx: Send + Sync, Out: Send + Sync> DagScheduler<Ctx, Out> {
    /// Creates a new [`DagScheduler`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: SequentialExecutor::new(),
        }
    }

    /// Registers a [`SchedulableTask`].
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError::DuplicateTask`] if `task.id()` is already registered.
    pub fn register(
        &mut self,
        task: Arc<dyn SchedulableTask<Ctx, Out>>,
    ) -> Result<(), SchedulerError> {
        self.inner.register(task)
    }

    /// Returns the compiled dependency waves.
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if dependencies are missing or cyclic.
    pub fn waves(&self) -> Result<Vec<Vec<String>>, SchedulerError> {
        self.inner.compile_waves()
    }

    /// Executes the scheduled DAG (sequentially in topological order for v0.1.0).
    ///
    /// # Errors
    ///
    /// Returns [`SchedulerError`] if compilation or execution fails.
    pub async fn execute(&self, ctx: &Ctx) -> Result<Vec<(String, Out)>, SchedulerError> {
        self.inner.run(ctx).await
    }
}

impl<Ctx: Send + Sync, Out: Send + Sync> Default for DagScheduler<Ctx, Out> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyTask {
        id: &'static str,
        deps: &'static [&'static str],
    }

    #[async_trait]
    impl SchedulableTask<(), &'static str> for DummyTask {
        fn id(&self) -> &'static str {
            self.id
        }

        fn dependencies(&self) -> &[&'static str] {
            self.deps
        }

        async fn execute(&self, _ctx: &()) -> Result<&'static str, SchedulerError> {
            Ok(self.id)
        }
    }

    #[tokio::test]
    async fn diamond_dag_executes_in_topological_waves() -> Result<(), SchedulerError> {
        let mut dag = DagScheduler::new();
        dag.register(Arc::new(DummyTask {
            id: "spf",
            deps: &[],
        }))?;
        dag.register(Arc::new(DummyTask {
            id: "dkim",
            deps: &[],
        }))?;
        dag.register(Arc::new(DummyTask {
            id: "dmarc",
            deps: &["spf", "dkim"],
        }))?;
        dag.register(Arc::new(DummyTask {
            id: "store",
            deps: &["dmarc"],
        }))?;

        let waves = dag.waves()?;
        assert_eq!(
            waves,
            vec![vec!["dkim", "spf"], vec!["dmarc"], vec!["store"]]
        );

        let results = dag.execute(&()).await?;
        let order: Vec<String> = results.into_iter().map(|(id, _)| id).collect();
        assert_eq!(order, vec!["dkim", "spf", "dmarc", "store"]);
        Ok(())
    }

    #[test]
    fn missing_dependency_is_rejected() -> Result<(), SchedulerError> {
        let mut exec = SequentialExecutor::<(), &'static str>::new();
        exec.register(Arc::new(DummyTask {
            id: "dmarc",
            deps: &["spf"],
        }))?;
        assert!(matches!(
            exec.compile_waves(),
            Err(SchedulerError::MissingDependency { .. })
        ));
        Ok(())
    }
}
