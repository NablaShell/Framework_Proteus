// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

//! DAG-шаг `memory_regions`: сохраняет отфильтрованную карту регионов
//! процесса для последующей точечной работы из Lua/Python.

use crate::config::{StepConfig, Value};
use crate::context::ExecutionContext;
use crate::error::Result;
use crate::memory::dump::RegionFilter;
use crate::memory::process::ProcessMemory;
use crate::memory::{MemoryBackend, MemoryRegion};
use crate::steps::common::resolve_pid;
use crate::steps::StepExecutor;
use std::collections::HashMap;

/// Шаг, сохраняющий регионы памяти в виде массива структурированных объектов.
pub struct MemoryRegionsStep;

impl Default for MemoryRegionsStep {
    fn default() -> Self {
        Self
    }
}

impl MemoryRegionsStep {
    pub fn new() -> Self {
        Self
    }

    pub fn store_name(step: &StepConfig) -> String {
        step.store_as
            .clone()
            .unwrap_or_else(|| "memory_regions".to_string())
    }
}

impl StepExecutor for MemoryRegionsStep {
    fn execute(&self, step: &StepConfig, context: &mut ExecutionContext) -> Result<()> {
        let pid = resolve_pid(step, context, "memory_regions")?;

        let filter_name = param_string(step, "region_filter")
            .or_else(|| param_string(step, "regions"))
            .or_else(|| param_string(step, "filter"))
            .unwrap_or_else(|| "all".to_string());
        let filter = RegionFilter::parse(&filter_name)?;

        let process = ProcessMemory::new(pid)?;
        let all_regions = process.regions()?;
        let regions: Vec<&MemoryRegion> = all_regions
            .iter()
            .filter(|region| filter.matches(region))
            .collect();

        println!(
            "[MEMORY] Regions for pid {} ({}), filter={}: {} of {} regions",
            pid,
            process.get_name(),
            filter_name,
            regions.len(),
            all_regions.len()
        );

        let entries: Vec<Value> = regions.iter().map(|region| region_to_value(region)).collect();
        let count = entries.len();

        let store_name = Self::store_name(step);
        context.set_variable(&store_name, Value::Array(entries));
        context.set_variable(
            &format!("{}_count", store_name),
            Value::Integer(count as i64),
        );
        context.set_variable("memory_regions_count", Value::Integer(count as i64));
        context.set_variable("last_regions_pid", Value::Integer(pid as i64));

        Ok(())
    }

    fn validate(&self, step: &StepConfig) -> Result<()> {
        if let Some(filter) = param_string(step, "region_filter")
            .or_else(|| param_string(step, "regions"))
            .or_else(|| param_string(step, "filter"))
        {
            RegionFilter::parse(&filter)?;
        }

        Ok(())
    }
}

fn region_to_value(region: &MemoryRegion) -> Value {
    let mut fields = HashMap::new();
    fields.insert("start".to_string(), Value::Integer(region.start as i64));
    fields.insert("end".to_string(), Value::Integer(region.end as i64));
    fields.insert("size".to_string(), Value::Integer(region.size as i64));
    fields.insert("perms".to_string(), Value::String(permissions_string(region)));
    fields.insert(
        "name".to_string(),
        region
            .name
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null),
    );

    Value::Object(fields)
}

fn permissions_string(region: &MemoryRegion) -> String {
    format!(
        "{}{}{}",
        if region.permissions.read { 'r' } else { '-' },
        if region.permissions.write { 'w' } else { '-' },
        if region.permissions.execute { 'x' } else { '-' },
    )
}

fn param_string(step: &StepConfig, name: &str) -> Option<String> {
    step.parameters
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ActionType;

    #[test]
    fn lists_regions_of_current_process() {
        let mut parameters = HashMap::new();
        parameters.insert(
            "pid".to_string(),
            Value::Integer(std::process::id() as i64),
        );
        parameters.insert(
            "region_filter".to_string(),
            Value::String("all".to_string()),
        );

        let step = StepConfig {
            id: "regions".to_string(),
            name: "Regions".to_string(),
            action: ActionType::MemoryRegions,
            parameters,
            depends_on: Vec::new(),
            condition: None,
            store_as: Some("regions".to_string()),
            timeout: None,
        };

        let mut context = ExecutionContext::new();
        MemoryRegionsStep::new()
            .execute(&step, &mut context)
            .expect("memory_regions should succeed");

        let regions = context.get_variable("regions").expect("regions variable");
        let Value::Array(entries) = regions else {
            panic!("regions must be an array");
        };

        assert!(!entries.is_empty(), "current process must have regions");
        for entry in entries.iter().take(8) {
            let Value::Object(fields) = entry else {
                panic!("region must be an object");
            };

            let start = fields.get("start").and_then(Value::as_i64).unwrap();
            let end = fields.get("end").and_then(Value::as_i64).unwrap();
            let size = fields.get("size").and_then(Value::as_i64).unwrap();
            assert!(start < end);
            assert_eq!(end - start, size);
            assert!(fields.get("perms").and_then(Value::as_str).is_some());
            assert!(fields.contains_key("name"));
        }

        assert_eq!(
            context
                .get_variable("regions_count")
                .ok()
                .and_then(Value::as_i64),
            Some(entries.len() as i64)
        );
    }

    #[test]
    fn rejects_unknown_region_filter() {
        let mut parameters = HashMap::new();
        parameters.insert(
            "region_filter".to_string(),
            Value::String("definitely-not-a-filter".to_string()),
        );

        let step = StepConfig {
            id: "regions".to_string(),
            name: "Regions".to_string(),
            action: ActionType::MemoryRegions,
            parameters,
            depends_on: Vec::new(),
            condition: None,
            store_as: None,
            timeout: None,
        };

        assert!(MemoryRegionsStep::new().validate(&step).is_err());
    }
}
