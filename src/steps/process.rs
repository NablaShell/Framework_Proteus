// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

use crate::config::{StepConfig, Value};
use crate::context::ExecutionContext;
use crate::error::{FrameworkError, Result};
use crate::steps::common::resolve_pid;
use crate::steps::StepExecutor;
use std::io::Write;
use std::process::{Command, Stdio};

fn validate_process_name(name: &str) -> Result<&str> {
    let needle = name.trim();
    if needle.is_empty() {
        return Err(FrameworkError::ProcessError(
            "Process name must not be empty".to_string(),
        ));
    }
    Ok(needle)
}

/// Ищет PID процесса по имени исполняемого файла (без учёта регистра).
///
/// Linux-реализация обходит `/proc/<pid>/comm` и `/proc/<pid>/exe`.
#[cfg(target_os = "linux")]
pub fn find_pid_by_name(name: &str) -> Result<Option<u32>> {
    let needle = validate_process_name(name)?;

    let entries = std::fs::read_dir("/proc").map_err(|e| {
        FrameworkError::ProcessError(format!("Failed to enumerate /proc: {}", e))
    })?;

    let mut matches = Vec::new();
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(pid) = file_name.to_str().and_then(|name| name.parse::<u32>().ok()) else {
            continue;
        };

        if process_matches_name(pid, needle) {
            matches.push(pid);
        }
    }

    matches.sort_unstable();
    Ok(matches.into_iter().next())
}

/// Ищет PID процесса по имени исполняемого файла (без учёта регистра).
///
/// Windows-реализация использует снимок ToolHelp32:
/// `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)` и
/// `Process32FirstW`/`Process32NextW`.
#[cfg(target_os = "windows")]
pub fn find_pid_by_name(name: &str) -> Result<Option<u32>> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let needle = validate_process_name(name)?;
    let mut snapshot = INVALID_HANDLE_VALUE;

    // Снимок может кратковременно вернуть ERROR_BAD_LENGTH — повторяем.
    for _ in 0..5 {
        // SAFETY: CreateToolhelp32Snapshot не имеет небезопасных предусловий.
        snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot != INVALID_HANDLE_VALUE && snapshot != 0 {
            break;
        }
    }

    if snapshot == INVALID_HANDLE_VALUE || snapshot == 0 {
        // SAFETY: GetLastError не требует предусловий.
        let code = unsafe { GetLastError() };
        return Err(FrameworkError::ProcessError(format!(
            "CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS) failed (error {})",
            code
        )));
    }

    // SAFETY: PROCESSENTRY32W — POD-структура, zeroed допустим;
    // dwSize обязателен перед вызовом Process32FirstW.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    let mut found = None;
    // SAFETY: snapshot валиден, entry корректно инициализирован.
    let mut has_entry = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;

    while has_entry {
        if wide_to_string(&entry.szExeFile).eq_ignore_ascii_case(needle) {
            found = Some(entry.th32ProcessID);
            break;
        }

        // SAFETY: те же инварианты, что и для Process32FirstW.
        has_entry = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
    }

    // SAFETY: снимок успешно создан и закрывается ровно один раз.
    unsafe {
        let _ = CloseHandle(snapshot);
    }

    Ok(found)
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub fn find_pid_by_name(_name: &str) -> Result<Option<u32>> {
    Err(FrameworkError::ProcessError(
        "Process lookup is not supported on this platform".to_string(),
    ))
}

#[cfg(target_os = "linux")]
fn process_matches_name(pid: u32, needle: &str) -> bool {
    if let Ok(comm) = std::fs::read_to_string(format!("/proc/{}/comm", pid)) {
        if comm.trim().eq_ignore_ascii_case(needle) {
            return true;
        }
    }

    if let Ok(exe) = std::fs::read_link(format!("/proc/{}/exe", pid)) {
        if let Some(file_name) = exe.file_name() {
            if file_name.to_string_lossy().eq_ignore_ascii_case(needle) {
                return true;
            }
        }
    }

    // Wine/Proton запускает Windows exe как аргумент wine64, поэтому
    // проверяем ещё и командную строку процесса.
    if let Ok(cmdline) = std::fs::read(format!("/proc/{}/cmdline", pid)) {
        let cmdline = String::from_utf8_lossy(&cmdline);
        for argument in cmdline.split('\0').filter(|arg| !arg.is_empty()) {
            // Пути Windows могут использовать обратные слэши (Z:\...\Game.exe).
            let file_name = argument
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(argument);
            if file_name.eq_ignore_ascii_case(needle) {
                return true;
            }
        }
    }

    false
}

#[cfg(target_os = "windows")]
fn wide_to_string(buffer: &[u16]) -> String {
    let len = buffer
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..len])
}

/// Шаг для запуска процесса (включая Python)
pub struct SpawnProcessStep;

impl StepExecutor for SpawnProcessStep {
    fn execute(&self, step: &StepConfig, context: &mut ExecutionContext) -> Result<()> {
        let command = step.parameters.get("command")
            .and_then(|v| v.as_str())
            .ok_or_else(|| FrameworkError::StepError(
                "SpawnProcess step requires 'command' parameter".to_string()
            ))?;
        
        // Интерполируем переменные
        let command = context.interpolate_string(command);
        
        let args = step.parameters.get("args")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .map(|s| context.interpolate_string(s))
                    .collect::<Vec<String>>()
            })
            .unwrap_or_default();
        
        let working_dir = step.parameters.get("working_dir")
            .and_then(|v| v.as_str())
            .map(|s| context.interpolate_string(s));
        
        // Проверяем, не Python ли это
        let interpreter = step.parameters.get("interpreter")
            .and_then(|v| v.as_str())
            .map(|s| context.interpolate_string(s));
        
        let mut cmd = if let Some(interp) = interpreter {
            let mut c = Command::new(interp);
            c.arg(&command); // command здесь - это скрипт
            c
        } else if command.ends_with(".py") {
            // Автоматически определяем Python
            let mut c = Command::new("python3");
            c.arg(&command);
            c
        } else {
            Command::new(&command)
        };
        
        cmd.args(&args);
        
        if let Some(dir) = &working_dir {
            cmd.current_dir(dir);
        }
        
        // Настраиваем вывод
        let capture = step.parameters.get("capture_output")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        
        if capture {
            cmd.stdout(Stdio::piped());
            cmd.stderr(Stdio::piped());
        }
        
        let child = cmd.spawn()
            .map_err(|e| FrameworkError::ProcessError(
                format!("Failed to spawn process '{}': {}", command, e)
            ))?;
        
        let pid = child.id();
        println!("[PROCESS] Started '{}' with PID {}", command, pid);
        
        // Сохраняем PID
        if let Some(store_as) = &step.store_as {
            context.set_variable(store_as, Value::Integer(pid as i64));
        }
        context.set_variable("last_pid", Value::Integer(pid as i64));
        
        // Ожидание завершения
        let wait = step.parameters.get("wait")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        
        if wait {
            let output = child.wait_with_output()
                .map_err(|e| FrameworkError::ProcessError(
                    format!("Failed to wait for process: {}", e)
                ))?;
            
            println!("[PROCESS] Process {} exited with status: {}", pid, output.status);
            
            if let Some(store_output) = step.parameters.get("store_output")
                .and_then(|v| v.as_str()) 
            {
                let stdout = String::from_utf8_lossy(&output.stdout).to_string();
                context.set_variable(store_output, Value::String(stdout));
            }
            
            if let Some(store_error) = step.parameters.get("store_error")
                .and_then(|v| v.as_str()) 
            {
                let stderr = String::from_utf8_lossy(&output.stderr).to_string();
                context.set_variable(store_error, Value::String(stderr));
            }
        }
        
        Ok(())
    }
    
    fn validate(&self, step: &StepConfig) -> Result<()> {
        if !step.parameters.contains_key("command") {
            return Err(FrameworkError::StepError(
                "SpawnProcess step requires 'command' parameter".to_string()
            ));
        }
        Ok(())
    }
}

/// Шаг для запуска Python скрипта
pub struct RunPythonStep;

impl StepExecutor for RunPythonStep {
    fn execute(&self, step: &StepConfig, context: &mut ExecutionContext) -> Result<()> {
        let script = step.parameters.get("script")
            .and_then(|v| v.as_str())
            .map(|s| context.interpolate_string(s));
        
        let script_path = step.parameters.get("script_path")
            .and_then(|v| v.as_str())
            .map(|s| context.interpolate_string(s));
        
        let args = step.parameters.get("args")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .map(|s| context.interpolate_string(s))
                    .collect::<Vec<String>>()
            })
            .unwrap_or_default();

        let output_format = step.parameters.get("output_format")
            .and_then(|v| v.as_str())
            .unwrap_or("text")
            .trim()
            .to_ascii_lowercase();
        if output_format != "text" && output_format != "json" {
            return Err(FrameworkError::StepError(format!(
                "RunPython 'output_format' must be 'text' or 'json', got '{}'",
                output_format
            )));
        }

        let input_json = build_input_json(step, context)?;
        
        // Определяем интерпретатор
        let python = step.parameters.get("python")
            .and_then(|v| v.as_str())
            .unwrap_or("python3");
        
        let mut cmd = Command::new(python);
        
        if let Some(path) = &script_path {
            cmd.arg(path);
        } else if let Some(code) = &script {
            // Используем -c для inline скрипта
            cmd.arg("-c").arg(code);
        } else {
            return Err(FrameworkError::StepError(
                "RunPython step requires 'script' or 'script_path' parameter".to_string()
            ));
        }
        
        cmd.args(&args);
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        if let Some(json) = &input_json {
            cmd.stdin(Stdio::piped());
            cmd.env("PROTEUS_INPUT", json);
        }
        
        let output = if let Some(json) = &input_json {
            let mut child = cmd.spawn()
                .map_err(|e| FrameworkError::ProcessError(
                    format!("Failed to run Python script: {}", e)
                ))?;

            if let Some(mut stdin) = child.stdin.take() {
                if let Err(error) = stdin.write_all(json.as_bytes()) {
                    // Скрипт может не читать stdin — это не ошибка шага.
                    if error.kind() != std::io::ErrorKind::BrokenPipe {
                        return Err(FrameworkError::IoError(error));
                    }
                }
            }

            child.wait_with_output()
                .map_err(|e| FrameworkError::ProcessError(
                    format!("Failed to wait for Python script: {}", e)
                ))?
        } else {
            cmd.output()
                .map_err(|e| FrameworkError::ProcessError(
                    format!("Failed to run Python script: {}", e)
                ))?
        };
        
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        
        if !stdout.is_empty() {
            println!("[PYTHON] Output:\n{}", stdout);
        }
        
        if !stderr.is_empty() {
            eprintln!("[PYTHON] Error:\n{}", stderr);
        }
        
        if !output.status.success() {
            return Err(FrameworkError::StepError(
                format!("Python script failed with status: {}", output.status)
            ));
        }

        let json_output = if output_format == "json" {
            Some(serde_json::from_str::<serde_json::Value>(stdout.trim())
                .map_err(|e| FrameworkError::StepError(format!(
                    "Failed to parse Python stdout as JSON: {}", e
                )))?)
        } else {
            None
        };
        
        // Сохраняем вывод
        if let Some(store_as) = &step.store_as {
            if let Some(parsed) = &json_output {
                context.set_variable(store_as, json_to_value(parsed));
            } else {
                context.set_variable(store_as, Value::String(stdout));
            }
        }
        
        Ok(())
    }
    
    fn validate(&self, step: &StepConfig) -> Result<()> {
        if !step.parameters.contains_key("script") && !step.parameters.contains_key("script_path") {
            return Err(FrameworkError::StepError(
                "RunPython step requires 'script' or 'script_path' parameter".to_string()
            ));
        }

        if let Some(format) = step.parameters.get("output_format").and_then(|v| v.as_str()) {
            let format = format.trim().to_ascii_lowercase();
            if format != "text" && format != "json" {
                return Err(FrameworkError::StepError(format!(
                    "RunPython 'output_format' must be 'text' or 'json', got '{}'",
                    format
                )));
            }
        }

        Ok(())
    }
}

/// Сериализует выбранные переменные контекста в JSON-объект для Python.
fn build_input_json(step: &StepConfig, context: &ExecutionContext) -> Result<Option<String>> {
    let Some(raw) = step.parameters.get("input_vars") else {
        return Ok(None);
    };

    let names: Vec<String> = match raw {
        Value::Array(items) => items
            .iter()
            .map(|item| {
                item.as_str().map(str::to_string).ok_or_else(|| {
                    FrameworkError::StepError(
                        "RunPython 'input_vars' array must contain only strings".to_string(),
                    )
                })
            })
            .collect::<Result<Vec<_>>>()?,
        Value::String(name) => vec![context.interpolate_string(name)],
        _ => {
            return Err(FrameworkError::StepError(
                "RunPython 'input_vars' must be an array of names or a single name".to_string(),
            ))
        }
    };

    let names: Vec<String> = names
        .into_iter()
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
        .collect();

    if names.is_empty() {
        return Ok(None);
    }

    let mut object = serde_json::Map::new();
    for name in names {
        let value = context.get_variable(&name).map_err(|_| {
            FrameworkError::StepError(format!(
                "RunPython 'input_vars': variable '{}' is not defined",
                name
            ))
        })?;
        let json = serde_json::to_value(value).map_err(|e| {
            FrameworkError::StepError(format!(
                "RunPython 'input_vars': failed to serialize '{}': {}",
                name, e
            ))
        })?;
        object.insert(name, json);
    }

    let json = serde_json::to_string(&serde_json::Value::Object(object)).map_err(|e| {
        FrameworkError::StepError(format!(
            "RunPython 'input_vars': failed to build JSON payload: {}",
            e
        ))
    })?;

    Ok(Some(json))
}

fn json_to_value(value: &serde_json::Value) -> Value {
    match value {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(value) => Value::Boolean(*value),
        serde_json::Value::Number(number) => number
            .as_i64()
            .map(Value::Integer)
            .or_else(|| number.as_f64().map(Value::Float))
            .unwrap_or(Value::Null),
        serde_json::Value::String(value) => Value::String(value.clone()),
        serde_json::Value::Array(items) => {
            Value::Array(items.iter().map(json_to_value).collect())
        }
        serde_json::Value::Object(fields) => Value::Object(
            fields
                .iter()
                .map(|(key, value)| (key.clone(), json_to_value(value)))
                .collect(),
        ),
    }
}

/// Шаг для поиска PID процесса по имени исполняемого файла
pub struct FindProcessStep;

impl Default for FindProcessStep {
    fn default() -> Self {
        Self
    }
}

impl FindProcessStep {
    pub fn new() -> Self {
        Self
    }
}

impl StepExecutor for FindProcessStep {
    fn execute(&self, step: &StepConfig, context: &mut ExecutionContext) -> Result<()> {
        let names = collect_process_names(step, context)?;

        let wait_seconds = step
            .parameters
            .get("wait_seconds")
            .or_else(|| step.parameters.get("wait"))
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .max(0) as u64;
        let interval_ms = step
            .parameters
            .get("interval_ms")
            .or_else(|| step.parameters.get("poll_interval_ms"))
            .and_then(Value::as_i64)
            .unwrap_or(500)
            .max(10) as u64;

        let started = std::time::Instant::now();
        let mut announced = false;

        loop {
            for process_name in &names {
                if let Some(pid) = find_pid_by_name(process_name)? {
                    println!(
                        "[PROCESS] Found '{}' with PID {}",
                        process_name, pid
                    );

                    if let Some(store_as) = &step.store_as {
                        context.set_variable(store_as, Value::Integer(pid as i64));
                    }

                    // Даём возможность связывать шаг с последующими
                    // memory/scan шагами.
                    context.set_variable("target_pid", Value::Integer(pid as i64));
                    context.set_variable("last_pid", Value::Integer(pid as i64));
                    context.set_variable(
                        "target_process_name",
                        Value::String(process_name.clone()),
                    );

                    return Ok(());
                }
            }

            if wait_seconds == 0
                || started.elapsed() >= std::time::Duration::from_secs(wait_seconds)
            {
                break;
            }

            if !announced {
                println!(
                    "[PROCESS] Waiting up to {}s for: {}",
                    wait_seconds,
                    names.join(", ")
                );
                announced = true;
            }

            std::thread::sleep(std::time::Duration::from_millis(interval_ms));
        }

        Err(FrameworkError::ProcessError(format!(
            "Process '{}' is not running",
            names.join("' / '")
        )))
    }

    fn validate(&self, step: &StepConfig) -> Result<()> {
        if !step.parameters.contains_key("name")
            && !step.parameters.contains_key("process_name")
            && !step.parameters.contains_key("names")
        {
            return Err(FrameworkError::StepError(
                "FindProcess step requires 'name', 'process_name' or 'names' parameter"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

/// Собирает список имён процессов из `names` (массив или строка) либо из
/// `name`/`process_name`. Порядок сохраняется: первое найденное имя
/// используется для PID.
fn collect_process_names(
    step: &StepConfig,
    context: &ExecutionContext,
) -> Result<Vec<String>> {
    let mut names = Vec::new();

    if let Some(value) = step.parameters.get("names") {
        match value {
            Value::Array(items) => {
                for item in items {
                    if let Some(name) = item.as_str() {
                        let name = context.interpolate_string(name).trim().to_string();
                        if !name.is_empty() {
                            names.push(name);
                        }
                    }
                }
            }
            Value::String(name) => {
                let name = context.interpolate_string(name).trim().to_string();
                if !name.is_empty() {
                    names.push(name);
                }
            }
            _ => {}
        }
    }

    if names.is_empty() {
        if let Some(value) = step
            .parameters
            .get("name")
            .or_else(|| step.parameters.get("process_name"))
        {
            if let Some(name) = value.as_str() {
                let name = context.interpolate_string(name).trim().to_string();
                if !name.is_empty() {
                    names.push(name);
                }
            }
        }
    }

    if names.is_empty() {
        return Err(FrameworkError::StepError(
            "FindProcess step requires a non-empty 'name' or 'names' parameter"
                .to_string(),
        ));
    }

    Ok(names)
}


/// Шаг для остановки процесса
pub struct KillProcessStep;

impl StepExecutor for KillProcessStep {
    fn execute(&self, step: &StepConfig, context: &mut ExecutionContext) -> Result<()> {
        let pid = resolve_pid(step, context, "kill_process")?;

        #[cfg(target_os = "linux")]
        {
            // SAFETY: libc::kill accepts any pid_t and does not dereference pointers.
            let result = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
            if result != 0 {
                let error = std::io::Error::last_os_error();
                return Err(FrameworkError::ProcessError(format!(
                    "Failed to send SIGTERM to PID {}: {}",
                    pid, error
                )));
            }
            println!("[PROCESS] Sent SIGTERM to PID {}", pid);
        }

        #[cfg(target_os = "windows")]
        {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::System::Threading::{
                OpenProcess, TerminateProcess, PROCESS_TERMINATE,
            };

            // SAFETY: TerminateProcess принимает валидный хендл, открытый с
            // PROCESS_TERMINATE, и закрывается через CloseHandle на всех путях.
            unsafe {
                let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
                if handle == 0 {
                    return Err(FrameworkError::ProcessError(format!(
                        "OpenProcess(PROCESS_TERMINATE) failed for PID {}",
                        pid
                    )));
                }

                let result = TerminateProcess(handle, 1);
                let _ = CloseHandle(handle);

                if result == 0 {
                    return Err(FrameworkError::ProcessError(format!(
                        "TerminateProcess failed for PID {}",
                        pid
                    )));
                }
            }
            println!("[PROCESS] Terminated PID {}", pid);
        }

        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            return Err(FrameworkError::ProcessError(
                "Kill process is not supported on this platform".to_string(),
            ));
        }

        Ok(())
    }
    
    fn validate(&self, _step: &StepConfig) -> Result<()> {
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::config::ActionType;
    use std::collections::HashMap;

    #[test]
    fn test_run_python_input_vars_and_json_output() {
        let mut parameters = HashMap::new();
        parameters.insert(
            "script".to_string(),
            Value::String(
                "import json, sys\n\
                 payload = json.load(sys.stdin)\n\
                 print(json.dumps({'doubled': payload['answer'] * 2, 'pid': payload['pid']}))"
                    .to_string(),
            ),
        );
        parameters.insert(
            "input_vars".to_string(),
            Value::Array(vec![
                Value::String("answer".to_string()),
                Value::String("pid".to_string()),
            ]),
        );
        parameters.insert(
            "output_format".to_string(),
            Value::String("json".to_string()),
        );

        let step = StepConfig {
            id: "python".to_string(),
            name: "Python".to_string(),
            action: ActionType::RunPython,
            parameters,
            depends_on: Vec::new(),
            condition: None,
            store_as: Some("python_result".to_string()),
            timeout: None,
        };

        let mut context = ExecutionContext::new();
        context.set_variable("answer", Value::Integer(21));
        context.set_variable("pid", Value::Integer(4242));

        RunPythonStep
            .execute(&step, &mut context)
            .expect("run_python should succeed");

        let result = context
            .get_variable("python_result")
            .expect("python_result variable");
        let Value::Object(fields) = result else {
            panic!("JSON output must be stored as an object");
        };

        assert_eq!(fields.get("doubled").and_then(Value::as_i64), Some(42));
        assert_eq!(fields.get("pid").and_then(Value::as_i64), Some(4242));
    }

    #[test]
    fn test_find_pid_by_current_process_name() {
        let pid = std::process::id();
        let name = std::fs::read_to_string(format!("/proc/{}/comm", pid))
            .unwrap()
            .trim()
            .to_string();

        let found = find_pid_by_name(&name).unwrap().unwrap();
        let found_name = std::fs::read_to_string(format!("/proc/{}/comm", found))
            .unwrap()
            .trim()
            .to_string();

        assert!(found_name.eq_ignore_ascii_case(&name));
    }

    #[test]
    fn test_find_pid_rejects_empty_name() {
        assert!(find_pid_by_name("   ").is_err());
    }

    fn find_step(parameters: HashMap<String, Value>) -> StepConfig {
        StepConfig {
            id: "find".to_string(),
            name: "Find".to_string(),
            action: ActionType::FindProcess,
            parameters,
            depends_on: Vec::new(),
            condition: None,
            store_as: Some("pid".to_string()),
            timeout: None,
        }
    }

    #[test]
    fn test_collect_process_names_from_array_with_interpolation() {
        let mut parameters = HashMap::new();
        parameters.insert(
            "names".to_string(),
            Value::Array(vec![
                Value::String("first.exe".to_string()),
                Value::String("${second}".to_string()),
            ]),
        );
        let step = find_step(parameters);

        let mut context = ExecutionContext::new();
        context.set_variable("second", Value::String("second.exe".to_string()));

        let names = collect_process_names(&step, &context).expect("names");
        assert_eq!(names, vec!["first.exe", "second.exe"]);
    }

    #[test]
    fn test_collect_process_names_from_single_name() {
        let mut parameters = HashMap::new();
        parameters.insert("name".to_string(), Value::String("game.exe".to_string()));
        let step = find_step(parameters);
        let context = ExecutionContext::new();

        let names = collect_process_names(&step, &context).expect("names");
        assert_eq!(names, vec!["game.exe"]);
    }

    #[test]
    fn test_collect_process_names_rejects_empty_list() {
        let mut parameters = HashMap::new();
        parameters.insert("names".to_string(), Value::Array(Vec::new()));
        let step = find_step(parameters);
        let context = ExecutionContext::new();

        assert!(collect_process_names(&step, &context).is_err());
    }
}
