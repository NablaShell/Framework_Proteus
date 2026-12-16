// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

pub mod print;
pub mod system;
pub mod variables;
pub mod control;
pub mod condition;
pub mod script;
pub mod scan;
pub mod memory;
pub mod forensics;
pub mod regions;
pub mod process;  
pub mod strings;
pub mod ue_steps;  

mod common;

use crate::config::StepConfig;
use std::sync::Arc;
use crate::context::ExecutionContext;
use crate::error::Result;

pub trait StepExecutor: Send + Sync {
    fn execute(&self, step: &StepConfig, context: &mut ExecutionContext) -> Result<()>;
    fn validate(&self, step: &StepConfig) -> Result<()>;
}

pub struct StepRegistry {
    executors: std::collections::HashMap<String, Arc<dyn StepExecutor>>,
}

impl Default for StepRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl StepRegistry {
    pub fn new() -> Self {
        let mut registry = Self {
            executors: std::collections::HashMap::new(),
        };
        
        registry.register("print", Box::new(print::PrintStep));
        registry.register("system", Box::new(system::SystemStep));
        registry.register("set_variable", Box::new(variables::SetVariableStep));
        registry.register("get_variable", Box::new(variables::GetVariableStep));
        registry.register("sleep", Box::new(control::SleepStep));
        registry.register("log", Box::new(control::LogStep));
        registry.register("if", Box::new(condition::IfStep));
        registry.register("script", Box::new(script::ScriptStep));
        registry.register("lua", Box::new(script::ScriptStep));
        registry.register("spawn_process", Box::new(process::SpawnProcessStep));
        registry.register("run_python", Box::new(process::RunPythonStep));
        registry.register("find_process", Box::new(process::FindProcessStep::new()));
        registry.register("kill_process", Box::new(process::KillProcessStep));
        
        // Memory steps (требуют настройки)
		// Убираем with_memory, теперь шаги сами создают ProcessMemory
		registry.register("scan", Box::new(scan::ScanStep::new()));
		registry.register("read_memory", Box::new(memory::ReadMemoryStep::new()));
		registry.register("write_memory", Box::new(memory::WriteMemoryStep::new()));
		registry.register("memory_info", Box::new(memory::MemoryInfoStep::new())); 
		registry.register("memory_regions", Box::new(regions::MemoryRegionsStep::new()));
		registry.register("scan_xor", Box::new(scan::ScanXorStep::new()));
		registry.register("dump_memory", Box::new(forensics::DumpMemoryStep::new()));
		registry.register("bruteforce_aead", Box::new(forensics::BruteforceAeadStep::new()));
		registry.register("find_key", Box::new(forensics::BruteforceAeadStep::new()));
		registry.register("bruteforce_key", Box::new(forensics::BruteforceKeyStep::new()));
		registry.register("find_aes_key", Box::new(forensics::BruteforceKeyStep::new()));
		registry.register("scan_process_key", Box::new(forensics::ScanProcessKeyStep::new()));
		registry.register("scan_key_ram", Box::new(forensics::ScanProcessKeyStep::new()));
		registry.register("find_key_ram", Box::new(forensics::ScanProcessKeyStep::new()));

		// EU steps
		registry.register("ue_scan", Box::new(ue_steps::UEScanStep::new()));
		registry.register("ue_walk_objects", Box::new(ue_steps::UEWalkObjectsStep::new()));
		registry.register("extract_strings", Box::new(strings::ExtractStringsStep::new()));
		       
        registry
    }
    
    pub fn register(&mut self, name: &str, executor: Box<dyn StepExecutor>) {
        self.executors.insert(name.to_string(), Arc::from(executor));
    }
    
    pub fn get(&self, name: &str) -> Option<&dyn StepExecutor> {
        self.executors.get(name).map(|e| e.as_ref())
    }

    pub fn get_arc(&self, name: &str) -> Option<Arc<dyn StepExecutor>> {
        self.executors.get(name).cloned()
    }

    pub fn clone_shared(&self) -> Self {
        Self {
            executors: self.executors.clone(),
        }
    }
}
