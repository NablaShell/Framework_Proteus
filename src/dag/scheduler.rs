// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

use std::collections::HashMap;
use std::sync::Arc;
use parking_lot::RwLock;
use rayon::prelude::*;
use crate::config::Config;
use crate::context::ExecutionContext;
use crate::dag::builder::DagBuilder;
use crate::error::{FrameworkError, Result};
use crate::steps::StepRegistry;

pub struct DagScheduler {
    registry: Arc<StepRegistry>,
}

impl DagScheduler {
    pub fn new(registry: StepRegistry) -> Self {
        Self {
            registry: Arc::new(registry),
        }
    }
    
    pub fn execute(&self, config: &Config, dag: &DagBuilder) -> Result<ExecutionContext> {
        let context = Arc::new(RwLock::new(ExecutionContext::new()));
        
        // Устанавливаем глобальные переменные и целевой бэкенд
        {
            let mut ctx = context.write();
            if let Some(variables) = &config.variables {
                for (key, value) in variables {
                    ctx.set_variable(key, value.clone());
                }
            }
            ctx.init_target(config.target.as_ref())?;
        }
        
        println!("=== Starting DAG Pipeline Execution ===");
        println!("Execution order: {} parallel groups", dag.get_parallel_groups_count());
        println!("Max parallelism: {} steps", dag.get_max_parallelism());
        println!();
        
        let step_map: HashMap<&str, &crate::config::StepConfig> = config.pipeline
            .iter()
            .map(|step| (step.id.as_str(), step))
            .collect();
        
        let mut completed_steps = 0;
        let total_steps = config.pipeline.len();
        
        // Выполняем шаги по уровням
        for (level_idx, level_group) in dag.get_execution_order().iter().enumerate() {
            println!("[Level {}/{}] Executing {} step(s)", 
                     level_idx + 1, 
                     dag.get_parallel_groups_count(),
                     level_group.len());
            
            // Выполняем шаги на текущем уровне параллельно
            let results: Vec<Result<()>> = level_group
                .par_iter()
                .map(|step_id| {
                    if let Some(step) = step_map.get(step_id.as_str()) {
                        self.execute_step(step, &context)
                    } else {
                        Err(FrameworkError::StepError(
                            format!("Step '{}' not found in configuration", step_id)
                        ))
                    }
                })
                .collect();
            
            // Проверяем результаты
            let mut has_errors = false;
            for (step_id, result) in level_group.iter().zip(results) {
                match result {
                    Ok(()) => {
                        completed_steps += 1;
                        println!("[SUCCESS] Step '{}' completed", step_id);
                    }
                    Err(e) => {
                        has_errors = true;
                        eprintln!("[ERROR] Step '{}' failed: {}", step_id, e);
                        
                        // Логируем ошибку в контекст
                        let mut ctx = context.write();
                        ctx.set_step_result(step_id, crate::context::StepResult {
                            success: false,
                            output: None,
                            duration: std::time::Duration::from_secs(0),
                            message: Some(e.to_string()),
                        });
                    }
                }
            }
            
            if has_errors {
                return Err(FrameworkError::StepError(
                    format!("Pipeline failed at level {}", level_idx + 1)
                ));
            }
            
            println!("[Level {}/{}] Completed", level_idx + 1, dag.get_parallel_groups_count());
            println!("Progress: {}/{} steps", completed_steps, total_steps);
            println!();
        }
        
        println!("=== DAG Pipeline Execution Completed ===");
        
        // Возвращаем контекст
        let context = Arc::try_unwrap(context)
            .map_err(|_| FrameworkError::ContextError("Failed to unwrap context".to_string()))?
            .into_inner();
        
        Ok(context)
    }
    
    fn execute_step(
        &self,
        step: &crate::config::StepConfig,
        context: &Arc<RwLock<ExecutionContext>>,
    ) -> Result<()> {
        let base_context = {
            let ctx = context.read();
            if let Some(condition) = &step.condition {
                let condition_result = self.evaluate_condition(condition, &ctx)?;
                if !condition_result {
                    println!("[SKIP] Step '{}' skipped (condition not met)", step.name);
                    return Ok(());
                }
            }
            ctx.clone()
        };

        let executor = self.registry.get_arc(&step.action.to_string())
            .ok_or_else(|| FrameworkError::StepError(
                format!("No executor found for action: {:?}", step.action)
            ))?;

        executor.validate(step)?;

        let mut result_context: Option<ExecutionContext> = None;
        let start = std::time::Instant::now();

        let result = if let Some(timeout_ms) = step.timeout {
            let (sender, receiver) = std::sync::mpsc::channel();
            let thread_step = step.clone();
            let thread_executor = Arc::clone(&executor);
            let mut thread_context = base_context.clone();

            std::thread::spawn(move || {
                let exec_result = thread_executor.execute(&thread_step, &mut thread_context);
                let _ = sender.send((exec_result, thread_context));
            });

            match receiver.recv_timeout(std::time::Duration::from_millis(timeout_ms)) {
                Ok((exec_result, ctx_after)) => {
                    result_context = Some(ctx_after);
                    exec_result
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(FrameworkError::StepError(
                    format!(
                        "Step '{}' timed out after {}ms (limit: {}ms)",
                        step.name,
                        start.elapsed().as_millis(),
                        timeout_ms
                    )
                )),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(FrameworkError::StepError(
                    format!("Step '{}' worker terminated unexpectedly", step.name)
                )),
            }
        } else {
            let mut local_context = base_context.clone();
            let exec_result = executor.execute(step, &mut local_context);
            result_context = Some(local_context);
            exec_result
        };
        let duration = start.elapsed();

        {
            let mut ctx = context.write();
            if result.is_ok() {
                if let Some(updated) = &result_context {
                    for (key, value) in updated.get_all_variables() {
                        if base_context.get_all_variables().get(key) != Some(value) {
                            ctx.set_variable(key, value.clone());
                        }
                    }
                }
            }

            let step_result = match &result {
                Ok(()) => crate::context::StepResult {
                    success: true,
                    output: None,
                    duration,
                    message: None,
                },
                Err(e) => crate::context::StepResult {
                    success: false,
                    output: None,
                    duration,
                    message: Some(e.to_string()),
                },
            };
            ctx.set_step_result(&step.id, step_result);
        }

        result
    }
    
    fn evaluate_condition(&self, condition: &str, context: &ExecutionContext) -> Result<bool> {
        // Простая оценка условий вида "${variable} == value"
        let interpolated = context.interpolate_string(condition);
        
        // Поддерживаемые операторы
        let operators = ["==", "!=", ">=", "<=", ">", "<"];
        
        for op in operators {
            if let Some(pos) = interpolated.find(op) {
                let left = interpolated[..pos].trim();
                let right = interpolated[pos + op.len()..].trim();
                
                return match op {
                    "==" => Ok(left == right),
                    "!=" => Ok(left != right),
                    ">=" => Ok(left >= right),
                    "<=" => Ok(left <= right),
                    ">" => Ok(left > right),
                    "<" => Ok(left < right),
                    _ => Ok(false),
                };
            }
        }
        
        // Если нет оператора, проверяем на true/false
        Ok(matches!(interpolated.to_lowercase().as_str(), "true" | "yes" | "1"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_from(yaml: &str) -> Config {
        Config::parse(yaml).expect("valid test config")
    }

    #[test]
    fn parallel_steps_run_concurrently() {
        let config = config_from(
            r#"
version: "1.0"
pipeline:
  - id: "first"
    name: "First sleep"
    action: "sleep"
    parameters:
      duration_ms: 200
  - id: "second"
    name: "Second sleep"
    action: "sleep"
    parameters:
      duration_ms: 200
"#,
        );

        let started = std::time::Instant::now();
        crate::PipelineExecutor::new()
            .execute(&config)
            .expect("pipeline should succeed");
        let elapsed = started.elapsed();

        assert!(
            elapsed < std::time::Duration::from_millis(350),
            "parallel steps were serialized: elapsed {:?}",
            elapsed
        );
    }

    #[test]
    fn hanging_step_aborts_on_timeout() {
        let config = config_from(
            r#"
version: "1.0"
pipeline:
  - id: "slow"
    name: "Slow sleep"
    action: "sleep"
    parameters:
      duration_ms: 500
    timeout: 50
"#,
        );

        let started = std::time::Instant::now();
        let result = crate::PipelineExecutor::new().execute(&config);
        let elapsed = started.elapsed();

        assert!(result.is_err(), "timed out step should fail");
        assert!(
            elapsed < std::time::Duration::from_millis(300),
            "timeout was not enforced promptly: elapsed {:?}",
            elapsed
        );
    }
}
