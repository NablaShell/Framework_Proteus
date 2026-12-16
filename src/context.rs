// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

use crate::config::{TargetConfig, TargetMode, Value};
use crate::error::{FrameworkError, Result};
use crate::memory::dump::DumpMemory;
use crate::memory::file::FileMemory;
use crate::memory::MemoryBackend;
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

#[derive(Clone)]
pub struct ExecutionContext {
    variables: HashMap<String, Value>,
    step_results: HashMap<String, StepResult>,
    target: Option<TargetConfig>,
    backend: Option<Arc<dyn MemoryBackend>>,
}

impl fmt::Debug for ExecutionContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecutionContext")
            .field("variables", &self.variables)
            .field("step_results", &self.step_results)
            .field("target", &self.target)
            .field(
                "backend",
                &self.backend.as_ref().map(|b| b.get_name().to_string()),
            )
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct StepResult {
    pub success: bool,
    pub output: Option<Value>,
    pub duration: std::time::Duration,
    pub message: Option<String>,
}

impl Default for ExecutionContext {
    fn default() -> Self {
        Self::new()
    }
}

impl ExecutionContext {
    pub fn new() -> Self {
        Self {
            variables: HashMap::new(),
            step_results: HashMap::new(),
            target: None,
            backend: None,
        }
    }

    pub fn init_target(&mut self, target: Option<&TargetConfig>) -> Result<()> {
        let Some(target) = target else {
            return Ok(());
        };
        self.target = Some(target.clone());

        match target.mode {
            TargetMode::File => {
                let raw_path = target
                    .parameters
                    .get("path")
                    .or_else(|| target.parameters.get("file"))
                    .map(String::as_str)
                    .unwrap_or(&target.name);
                let path = self.interpolate_string(raw_path);
                let base_override = target
                    .parameters
                    .get("base_address")
                    .map(|s| self.interpolate_string(s))
                    .map(|s| parse_u64_radix(&s))
                    .transpose()?;

                let file_mem = FileMemory::open(&path, base_override)?;
                let base = file_mem.base_address()?;
                self.set_variable("target_file", Value::String(path));
                self.set_variable("target_base", Value::Integer(base as i64));
                self.backend = Some(Arc::new(file_mem));
            }
            TargetMode::Dump => {
                let raw_path = target
                    .parameters
                    .get("path")
                    .or_else(|| target.parameters.get("file"))
                    .map(String::as_str)
                    .unwrap_or(&target.name);
                let path = self.interpolate_string(raw_path);
                let base_address = target
                    .parameters
                    .get("base_address")
                    .map(|s| self.interpolate_string(s))
                    .map(|s| parse_u64_radix(&s))
                    .transpose()?
                    .unwrap_or(0);

                let dump_mem = DumpMemory::new(&path, base_address)?;
                self.set_variable("dump_file", Value::String(path));
                self.set_variable("target_base", Value::Integer(base_address as i64));
                self.backend = Some(Arc::new(dump_mem));
            }
            TargetMode::Live => {
                if let Some(pid_str) = target.parameters.get("pid") {
                    let resolved = self.interpolate_string(pid_str);
                    if let Ok(pid) = resolved.trim().parse::<i64>() {
                        self.set_variable("target_pid", Value::Integer(pid));
                    }
                }
            }
        }

        Ok(())
    }

    pub fn get_target(&self) -> Option<&TargetConfig> {
        self.target.as_ref()
    }

    pub fn get_backend(&self) -> Option<Arc<dyn MemoryBackend>> {
        self.backend.clone()
    }

    pub fn set_backend(&mut self, backend: Arc<dyn MemoryBackend>) {
        self.backend = Some(backend);
    }

    pub fn set_variable(&mut self, name: &str, value: Value) {
        self.variables.insert(name.to_string(), value);
    }

    pub fn get_variable(&self, name: &str) -> Result<&Value> {
        self.variables
            .get(name)
            .ok_or_else(|| FrameworkError::ContextError(format!("Variable '{}' not found", name)))
    }

    pub fn set_step_result(&mut self, step_id: &str, result: StepResult) {
        self.step_results.insert(step_id.to_string(), result);
    }

    pub fn get_step_result(&self, step_id: &str) -> Option<&StepResult> {
        self.step_results.get(step_id)
    }

    pub fn interpolate_string(&self, input: &str) -> String {
        self.try_interpolate_string(input)
            .unwrap_or_else(|_| input.to_string())
    }

    pub fn try_interpolate_string(&self, input: &str) -> Result<String> {
        self.interpolate_recursive(input, 10)
    }

    fn interpolate_recursive(&self, input: &str, max_passes: usize) -> Result<String> {
        let mut result = input.to_string();

        for _ in 0..max_passes {
            let mut changed = false;

            for (key, value) in &self.variables {
                let pattern = format!("${{{}}}", key);
                if result.contains(&pattern) {
                    result = result.replace(&pattern, &value.to_string_value());
                    changed = true;
                }
            }

            if !changed || !result.contains("${") {
                return Ok(result);
            }
        }

        if result.contains("${") {
            Err(FrameworkError::ContextError(format!(
                "Cyclic or excessively deep variable interpolation while resolving '{}'",
                input
            )))
        } else {
            Ok(result)
        }
    }

    pub fn get_all_variables(&self) -> &HashMap<String, Value> {
        &self.variables
    }
}

pub(crate) fn parse_u64_radix(input: &str) -> Result<u64> {
    let trimmed = input.trim();
    if let Some(hex_str) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex_str, 16).map_err(|e| {
            FrameworkError::StepError(format!("Invalid hex value '{}': {}", input, e))
        })
    } else {
        trimmed.parse::<u64>().map_err(|e| {
            FrameworkError::StepError(format!("Invalid integer value '{}': {}", input, e))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cyclic_variable_interpolation_returns_error() {
        let mut context = ExecutionContext::new();
        context.set_variable("a", Value::String("${b}".to_string()));
        context.set_variable("b", Value::String("${a}".to_string()));

        assert!(context.try_interpolate_string("${a}").is_err());
        assert_eq!(context.interpolate_string("${a}"), "${a}");
    }
}
