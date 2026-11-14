// Copyright (C) 2026 NablaShell. All rights reserved.
// Licensed under the Functional Source License, Version 1.1, ALv2 Future License.
// See LICENSE file for details.

//! DAG-шаги для memory-форензики и криптоанализа дампов:
//! * `dump_memory` — выгрузка выбранных регионов процесса в один файл;
//! * `bruteforce_aead` — поиск AEAD-ключа в дампе по проверочному блоку.

use crate::config::{StepConfig, Value};
use crate::context::ExecutionContext;
use crate::error::{FrameworkError, Result};
use crate::memory::bruteforce::{bruteforce_key_in_slice, AeadAlgorithm, BruteforceJob, KeyMatch};
use crate::memory::dump::{dump_process_memory, DumpOptions, DumpReport, RegionFilter};
use crate::memory::process::ProcessMemory;
use crate::memory::MemoryBackend;
use crate::steps::common::resolve_pid;
use base64::engine::general_purpose::{
    STANDARD as BASE64_STANDARD, STANDARD_NO_PAD as BASE64_STANDARD_NO_PAD,
    URL_SAFE as BASE64_URL_SAFE, URL_SAFE_NO_PAD as BASE64_URL_SAFE_NO_PAD,
};
use base64::Engine;
use memmap2::Mmap;
use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};

/// Шаг `dump_memory`: сохраняет читаемые регионы процесса в бинарный дамп.
pub struct DumpMemoryStep;

impl Default for DumpMemoryStep {
    fn default() -> Self {
        Self
    }
}

impl DumpMemoryStep {
    pub fn new() -> Self {
        Self
    }
}

impl crate::steps::StepExecutor for DumpMemoryStep {
    fn execute(&self, step: &StepConfig, context: &mut ExecutionContext) -> Result<()> {
        let pid = resolve_pid(step, context, "dump_memory")?;

        let output = param_string(step, "output_file")
            .or_else(|| param_string(step, "output"))
            .map(|s| context.interpolate_string(&s))
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                FrameworkError::StepError(
                    "dump_memory step requires 'output_file' (or 'output') parameter".to_string(),
                )
            })?;

        let region_filter = param_string(step, "region_filter")
            .or_else(|| param_string(step, "regions"))
            .unwrap_or_else(|| "rw".to_string());
        let region_filter = RegionFilter::parse(&region_filter)?;

        let max_size = param_i64(step, "max_size").unwrap_or(0).max(0) as usize;
        let include_maps = param_bool(step, "include_maps").unwrap_or(true);

        let options = DumpOptions {
            region_filter,
            max_size,
            include_maps,
            ..DumpOptions::default()
        };

        let mut process = ProcessMemory::new(pid)?;
        process.open()?;

        println!(
            "[DUMP] Dumping pid {} ({}) with region_filter={:?}, max_size={}",
            pid,
            process.get_name(),
            region_filter,
            if max_size == 0 {
                "unlimited".to_string()
            } else {
                max_size.to_string()
            }
        );

        let output_path = PathBuf::from(&output);
        let report = dump_process_memory(&process, &output_path, &options)?;

        println!(
            "[DUMP] Wrote {} bytes from {} regions to {}",
            report.dumped_bytes, report.regions_count, output
        );
        if let Some(manifest) = report.manifest_path_string() {
            println!("[DUMP] Manifest: {}", manifest);
        }

        store_dump_result(step, context, &report);

        Ok(())
    }

    fn validate(&self, step: &StepConfig) -> Result<()> {
        if !step.parameters.contains_key("output_file")
            && !step.parameters.contains_key("output")
        {
            return Err(FrameworkError::StepError(
                "dump_memory step requires 'output_file' (or 'output') parameter".to_string(),
            ));
        }
        Ok(())
    }
}

/// Шаг `bruteforce_aead`: перебирает окна дампа и проверяет их как ключ AEAD.
pub struct BruteforceAeadStep;

impl Default for BruteforceAeadStep {
    fn default() -> Self {
        Self
    }
}

impl BruteforceAeadStep {
    pub fn new() -> Self {
        Self
    }
}

impl crate::steps::StepExecutor for BruteforceAeadStep {
    fn execute(&self, step: &StepConfig, context: &mut ExecutionContext) -> Result<()> {
        let dump_file = resolve_dump_file(step, context)?;

        let algorithm_name = param_string(step, "cipher")
            .or_else(|| param_string(step, "algorithm"))
            .unwrap_or_else(|| "chacha20-poly1305".to_string());
        let algorithm = AeadAlgorithm::parse(&algorithm_name)?;

        let key_size = param_i64(step, "key_size")
            .map(|value| value.max(0) as usize)
            .unwrap_or_else(|| algorithm.default_key_size());

        let stride = param_i64(step, "stride")
            .or_else(|| param_i64(step, "window_step"))
            .unwrap_or(8);
        if stride <= 0 {
            return Err(FrameworkError::StepError(
                "bruteforce_aead 'stride' must be greater than zero".to_string(),
            ));
        }
        let stride = stride as usize;

        let min_unique_bytes = param_i64(step, "min_unique_bytes")
            .or_else(|| param_i64(step, "unique_bytes"))
            .unwrap_or(20)
            .max(0) as usize;
        let min_unique_bytes = min_unique_bytes.min(key_size);

        let verify = load_verify_input(step, context, algorithm)?;
        let aad = load_aad(step, context)?;
        let expected_plaintext = load_expected_plaintext(step)?;

        let job = BruteforceJob {
            algorithm,
            key_size,
            stride,
            min_unique_bytes,
            nonce: verify.nonce,
            ciphertext: verify.ciphertext,
            aad,
            expected_plaintext,
        };
        job.validate()?;

        println!(
            "[CRYPTO] Searching {} key in {} (stride={}, min_unique_bytes={})",
            algorithm.name(),
            dump_file.display(),
            stride,
            min_unique_bytes
        );

        let file_size = std::fs::metadata(&dump_file)
            .map_err(|e| {
                FrameworkError::StepError(format!(
                    "Failed to stat dump file '{}': {}",
                    dump_file.display(),
                    e
                ))
            })?
            .len();

        let found = if file_size == 0 {
            None
        } else {
            let file = File::open(&dump_file).map_err(|e| {
                FrameworkError::StepError(format!(
                    "Failed to open dump file '{}': {}",
                    dump_file.display(),
                    e
                ))
            })?;

            // SAFETY: файл открыт только на чтение и не изменяется нами во
            // время перебора. Срез mmap живёт дольше всех rayon-потоков.
            let mmap = unsafe {
                Mmap::map(&file).map_err(|e| {
                    FrameworkError::StepError(format!(
                        "Failed to mmap dump file '{}': {}",
                        dump_file.display(),
                        e
                    ))
                })?
            };

            bruteforce_key_in_slice(&mmap, &job)?
        };

        match found {
            Some(found) => {
                let key_hex = found.key_hex();
                println!(
                    "[CRYPTO] Found key {} at offset {} (0x{:x}) in {}",
                    key_hex,
                    found.offset,
                    found.offset,
                    dump_file.display()
                );

                if let Some(virtual_address) =
                    virtual_address_for_offset(&dump_file, found.offset as u64)
                {
                    println!(
                        "[CRYPTO] Key file offset 0x{:x} maps to virtual address 0x{:x}",
                        found.offset, virtual_address
                    );
                }

                store_found_key(step, context, &dump_file, algorithm, &found);
            }
            None => {
                println!(
                    "[CRYPTO] No valid {} key found in {}",
                    algorithm.name(),
                    dump_file.display()
                );
                store_not_found(step, context, &dump_file, algorithm);
            }
        }

        Ok(())
    }

    fn validate(&self, step: &StepConfig) -> Result<()> {
        if verify_value(step, "ciphertext").is_none() {
            return Err(FrameworkError::StepError(
                "bruteforce_aead step requires 'ciphertext' (top-level or in 'verify')"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

struct VerifyInput {
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
}

fn load_verify_input(
    step: &StepConfig,
    context: &ExecutionContext,
    algorithm: AeadAlgorithm,
) -> Result<VerifyInput> {
    let nonce_param = verify_string(step, "nonce");
    let nonce_offset = verify_i64(step, "nonce_offset");
    let ciphertext_offset = verify_i64(step, "ciphertext_offset");
    let ciphertext_length = verify_i64(step, "ciphertext_length");
    let format = verify_string(step, "format")
        .map(|value| value.trim().to_ascii_lowercase())
        .unwrap_or_default();

    let ciphertext_value = verify_string(step, "ciphertext").ok_or_else(|| {
        FrameworkError::StepError(
            "bruteforce_aead step requires 'ciphertext' (top-level or inside 'verify')"
                .to_string(),
        )
    })?;
    let ciphertext_value = context.interpolate_string(&ciphertext_value);
    let trimmed = ciphertext_value.trim();

    if Path::new(trimmed).is_file() {
        let data = std::fs::read(trimmed).map_err(|e| {
            FrameworkError::StepError(format!(
                "Failed to read ciphertext file '{}': {}",
                trimmed, e
            ))
        })?;

        match format.as_str() {
            "lcvault1" => {
                const MAGIC: &[u8] = b"LCVAULT1";
                if !data.starts_with(MAGIC) {
                    return Err(FrameworkError::StepError(format!(
                        "Ciphertext file '{}' is not in lcvault1 format (missing LCVAULT1 magic)",
                        trimmed
                    )));
                }
                let nonce_start = MAGIC.len();
                let nonce = read_range(&data, nonce_start, algorithm.nonce_len(), "nonce")?
                    .to_vec();
                let ciphertext =
                    read_range(&data, nonce_start + algorithm.nonce_len(), data.len().saturating_sub(nonce_start + algorithm.nonce_len()), "ciphertext")?
                        .to_vec();
                return Ok(VerifyInput { nonce, ciphertext });
            }
            "lc1" => {
                let text = std::str::from_utf8(&data).map_err(|e| {
                    FrameworkError::StepError(format!(
                        "lc1 ciphertext file '{}' is not valid UTF-8: {}",
                        trimmed, e
                    ))
                })?;
                return parse_lc1_or_raw_text(text, algorithm);
            }
            _ => {}
        }

        let nonce = match nonce_param.as_deref() {
            Some(value) => decode_binary(value, Some(algorithm.nonce_len()), "nonce")?,
            None => {
                let offset = nonce_offset.unwrap_or(0).max(0) as usize;
                read_range(&data, offset, algorithm.nonce_len(), "nonce")?.to_vec()
            }
        };

        let start = match ciphertext_offset {
            Some(value) => value.max(0) as usize,
            None if nonce_param.is_some() => 0,
            None => algorithm.nonce_len(),
        };

        let end = match ciphertext_length {
            Some(length) => start
                .checked_add(length.max(0) as usize)
                .ok_or_else(|| {
                    FrameworkError::StepError(
                        "ciphertext_offset + ciphertext_length overflows".to_string(),
                    )
                })?,
            None => data.len(),
        };

        let length = end.saturating_sub(start);
        let ciphertext = read_range(&data, start, length, "ciphertext")?.to_vec();

        Ok(VerifyInput { nonce, ciphertext })
    } else if format == "lc1" || trimmed.starts_with("lc1:") {
        parse_lc1_or_raw_text(trimmed, algorithm)
    } else {
        let nonce_value = nonce_param.ok_or_else(|| {
            FrameworkError::StepError(
                "bruteforce_aead requires 'nonce' when ciphertext is hex/base64".to_string(),
            )
        })?;
        let nonce = decode_binary(&nonce_value, Some(algorithm.nonce_len()), "nonce")?;
        let ciphertext = decode_binary(trimmed, None, "ciphertext")?;

        Ok(VerifyInput { nonce, ciphertext })
    }
}

/// Разбирает `lc1:<hex>` или строку формата `nonce||ciphertext||tag`.
fn parse_lc1_or_raw_text(text: &str, algorithm: AeadAlgorithm) -> Result<VerifyInput> {
    let trimmed = text.trim();
    let payload = trimmed
        .strip_prefix("lc1:")
        .or_else(|| trimmed.strip_prefix("LC1:"))
        .unwrap_or(trimmed);
    let bytes = if is_hex_string(payload) {
        decode_hex(payload, "lc1 payload")?
    } else {
        decode_base64(payload, "lc1 payload")?
    };

    if bytes.len() < algorithm.nonce_len() {
        return Err(FrameworkError::StepError(format!(
            "lc1 payload is too short for a {}-byte nonce",
            algorithm.nonce_len()
        )));
    }

    Ok(VerifyInput {
        nonce: bytes[..algorithm.nonce_len()].to_vec(),
        ciphertext: bytes[algorithm.nonce_len()..].to_vec(),
    })
}

fn verify_value<'a>(step: &'a StepConfig, name: &str) -> Option<&'a Value> {
    if let Some(value) = step.parameters.get(name) {
        return Some(value);
    }
    match step.parameters.get("verify") {
        Some(Value::Object(fields)) => fields.get(name),
        _ => None,
    }
}

fn verify_string(step: &StepConfig, name: &str) -> Option<String> {
    verify_value(step, name)
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn verify_i64(step: &StepConfig, name: &str) -> Option<i64> {
    let value = verify_value(step, name)?;
    match value {
        Value::Integer(number) => Some(*number),
        Value::Float(number) => Some(*number as i64),
        Value::String(text) => text.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn load_aad(step: &StepConfig, context: &ExecutionContext) -> Result<Vec<u8>> {
    if let Some(value) = verify_string(step, "aad_hex") {
        return decode_hex_value(&value, "aad_hex");
    }
    if let Some(value) = verify_string(step, "aad") {
        return Ok(context.interpolate_string(&value).into_bytes());
    }
    Ok(Vec::new())
}

fn load_expected_plaintext(step: &StepConfig) -> Result<Option<Vec<u8>>> {
    if let Some(value) = verify_string(step, "expected_plaintext_hex") {
        return decode_hex_value(&value, "expected_plaintext_hex").map(Some);
    }
    if let Some(value) = verify_string(step, "expected_plaintext") {
        return Ok(Some(value.into_bytes()));
    }
    Ok(None)
}

fn store_dump_result(step: &StepConfig, context: &mut ExecutionContext, report: &DumpReport) {
    let path = report.path.to_string_lossy().into_owned();
    let manifest = report.manifest_path_string();

    let mut stats = HashMap::new();
    stats.insert("path".to_string(), Value::String(path.clone()));
    stats.insert(
        "dump_file".to_string(),
        Value::String(path.clone()),
    );
    stats.insert(
        "dumped_bytes".to_string(),
        Value::Integer(report.dumped_bytes as i64),
    );
    stats.insert(
        "regions_count".to_string(),
        Value::Integer(report.regions_count as i64),
    );
    stats.insert(
        "selected_regions".to_string(),
        Value::Integer(report.selected_regions as i64),
    );
    stats.insert("truncated".to_string(), Value::Boolean(report.truncated));
    stats.insert(
        "manifest".to_string(),
        manifest.clone().map(Value::String).unwrap_or(Value::Null),
    );

    let stats_value = Value::Object(stats);

    if let Some(store_as) = &step.store_as {
        // Основная переменная — строка пути, чтобы её можно было
        // подставлять как ${dump_path} в dump_file следующего шага.
        context.set_variable(store_as, Value::String(path.clone()));
        context.set_variable(&format!("{}_stats", store_as), stats_value.clone());
    }

    context.set_variable(&format!("{}_stats", step.id), stats_value.clone());
    context.set_variable("last_dump_path", Value::String(path.clone()));
    context.set_variable("dump_manifest", manifest.map(Value::String).unwrap_or(Value::Null));
    context.set_variable(
        "dumped_bytes",
        Value::Integer(report.dumped_bytes as i64),
    );
    context.set_variable("regions_count", Value::Integer(report.regions_count as i64));
}

struct FoundResult {
    key_hex: String,
    offset: usize,
}

impl From<&KeyMatch> for FoundResult {
    fn from(value: &KeyMatch) -> Self {
        Self {
            key_hex: value.key_hex(),
            offset: value.offset,
        }
    }
}

fn store_found_key(
    step: &StepConfig,
    context: &mut ExecutionContext,
    dump_file: &Path,
    algorithm: AeadAlgorithm,
    found: &KeyMatch,
) {
    let found = FoundResult::from(found);
    let mut fields = HashMap::new();
    fields.insert("key_hex".to_string(), Value::String(found.key_hex.clone()));
    fields.insert("offset".to_string(), Value::Integer(found.offset as i64));
    fields.insert(
        "algorithm".to_string(),
        Value::String(algorithm.name().to_string()),
    );
    fields.insert(
        "dump_file".to_string(),
        Value::String(dump_file.to_string_lossy().into_owned()),
    );
    fields.insert("found".to_string(), Value::Boolean(true));

    let value = Value::Object(fields);

    if let Some(store_as) = &step.store_as {
        context.set_variable(store_as, value.clone());
    }
    context.set_variable("found_key", Value::String(found.key_hex));
    context.set_variable(
        "found_key_offset",
        Value::Integer(found.offset as i64),
    );
    context.set_variable("candidate_keys", Value::Array(vec![value]));
}

fn store_not_found(
    step: &StepConfig,
    context: &mut ExecutionContext,
    dump_file: &Path,
    algorithm: AeadAlgorithm,
) {
    let mut fields = HashMap::new();
    fields.insert("key_hex".to_string(), Value::Null);
    fields.insert("offset".to_string(), Value::Null);
    fields.insert(
        "algorithm".to_string(),
        Value::String(algorithm.name().to_string()),
    );
    fields.insert(
        "dump_file".to_string(),
        Value::String(dump_file.to_string_lossy().into_owned()),
    );
    fields.insert("found".to_string(), Value::Boolean(false));
    let value = Value::Object(fields);

    if let Some(store_as) = &step.store_as {
        context.set_variable(store_as, value);
    }
    context.set_variable("found_key", Value::String(String::new()));
    context.set_variable("found_key_offset", Value::Null);
    context.set_variable("candidate_keys", Value::Array(Vec::new()));
}

fn resolve_dump_file(step: &StepConfig, context: &ExecutionContext) -> Result<PathBuf> {
    for key in ["dump_file", "input"] {
        if let Some(value) = step.parameters.get(key) {
            return resolve_path_value(value, context);
        }
    }

    if let Ok(value) = context.get_variable("last_dump_path") {
        return resolve_path_value(value, context);
    }

    Err(FrameworkError::StepError(
        "bruteforce_aead requires 'dump_file'/'input' parameter or a dump_memory result".to_string(),
    ))
}

fn resolve_path_value(value: &Value, context: &ExecutionContext) -> Result<PathBuf> {
    match value {
        Value::String(text) => {
            let interpolated = context.interpolate_string(text);
            let trimmed = interpolated.trim();

            if !trimmed.is_empty() && Path::new(trimmed).is_file() {
                return Ok(PathBuf::from(trimmed));
            }

            // Разрешаем передать имя переменной без ${...}.
            if let Ok(variable) = context.get_variable(trimmed) {
                if let Some(path) = value_as_path(variable) {
                    return Ok(PathBuf::from(path));
                }
            }

            if trimmed.is_empty() {
                Err(FrameworkError::StepError(
                    "dump_file path is empty".to_string(),
                ))
            } else {
                Ok(PathBuf::from(trimmed))
            }
        }
        Value::Object(fields) => fields
            .get("path")
            .or_else(|| fields.get("dump_file"))
            .or_else(|| fields.get("file"))
            .and_then(Value::as_str)
            .map(PathBuf::from)
            .ok_or_else(|| {
                FrameworkError::StepError(
                    "dump_file object must contain 'path' or 'dump_file'".to_string(),
                )
            }),
        _ => Err(FrameworkError::StepError(
            "dump_file must be a path string or dump_memory result".to_string(),
        )),
    }
}

fn value_as_path(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Object(fields) => fields
            .get("path")
            .or_else(|| fields.get("dump_file"))
            .or_else(|| fields.get("file"))
            .and_then(Value::as_str)
            .map(str::to_string),
        _ => None,
    }
}

fn param_string(step: &StepConfig, name: &str) -> Option<String> {
    step.parameters
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn param_i64(step: &StepConfig, name: &str) -> Option<i64> {
    let value = step.parameters.get(name)?;
    match value {
        Value::Integer(number) => Some(*number),
        Value::Float(number) => Some(*number as i64),
        Value::String(text) => text.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn param_bool(step: &StepConfig, name: &str) -> Option<bool> {
    let value = step.parameters.get(name)?;
    match value {
        Value::Boolean(value) => Some(*value),
        Value::String(text) => match text.trim().to_ascii_lowercase().as_str() {
            "true" | "yes" | "1" => Some(true),
            "false" | "no" | "0" => Some(false),
            _ => None,
        },
        Value::Integer(number) => Some(*number != 0),
        _ => None,
    }
}

fn decode_binary(value: &str, expected_len: Option<usize>, what: &str) -> Result<Vec<u8>> {
    let trimmed = value.trim();

    let mut candidates = Vec::new();
    if let Some(hex_value) = trimmed.strip_prefix("hex:") {
        candidates.push(decode_hex(hex_value, what)?);
    } else if let Some(base64_value) = trimmed.strip_prefix("base64:") {
        candidates.push(decode_base64(base64_value, what)?);
    } else if let Some(hex_value) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        candidates.push(decode_hex(hex_value, what)?);
    } else {
        // Строка без префикса может быть и hex, и base64. Для nonce/base64
        // из одних hex-символов (например, "AAAAAAAAAAAAAAAA") выбираем
        // вариант нужной длины, а не первый успешно декодированный.
        if is_hex_string(trimmed) {
            if let Ok(bytes) = hex::decode(trimmed) {
                candidates.push(bytes);
            }
        }
        if let Ok(bytes) = decode_base64(trimmed, what) {
            if !candidates.iter().any(|candidate| candidate == &bytes) {
                candidates.push(bytes);
            }
        }
        if candidates.is_empty() {
            return Err(FrameworkError::StepError(format!(
                "{} is neither valid hex nor base64",
                what
            )));
        }
    }

    if let Some(expected) = expected_len {
        if let Some(bytes) = candidates.into_iter().find(|bytes| bytes.len() == expected) {
            return Ok(bytes);
        }
        return Err(FrameworkError::StepError(format!(
            "{} must be {} bytes, got no matching decoding",
            what, expected
        )));
    }

    candidates.into_iter().next().ok_or_else(|| {
        FrameworkError::StepError(format!("{} could not be decoded", what))
    })
}

fn decode_hex_value(value: &str, what: &str) -> Result<Vec<u8>> {
    let trimmed = value.trim();
    let trimmed = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    decode_hex(trimmed, what)
}

fn decode_hex(value: &str, what: &str) -> Result<Vec<u8>> {
    let compact: String = value.chars().filter(|c| !c.is_whitespace()).collect();
    if !compact.len().is_multiple_of(2) {
        return Err(FrameworkError::StepError(format!(
            "{} has an odd number of hex digits",
            what
        )));
    }
    hex::decode(&compact)
        .map_err(|e| FrameworkError::StepError(format!("Invalid hex {}: {}", what, e)))
}

fn decode_base64(value: &str, what: &str) -> Result<Vec<u8>> {
    let compact: String = value.chars().filter(|c| !c.is_whitespace()).collect();
    for engine in [
        &BASE64_STANDARD,
        &BASE64_STANDARD_NO_PAD,
        &BASE64_URL_SAFE,
        &BASE64_URL_SAFE_NO_PAD,
    ] {
        if let Ok(bytes) = engine.decode(&compact) {
            return Ok(bytes);
        }
    }
    Err(FrameworkError::StepError(format!(
        "Invalid base64 {}",
        what
    )))
}

fn is_hex_string(value: &str) -> bool {
    !value.is_empty()
        && value.len().is_multiple_of(2)
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn read_range<'a>(data: &'a [u8], offset: usize, len: usize, what: &str) -> Result<&'a [u8]> {
    let end = offset.checked_add(len).ok_or_else(|| {
        FrameworkError::StepError(format!("{} offset + length overflows", what))
    })?;

    if end > data.len() {
        return Err(FrameworkError::StepError(format!(
            "{} range {}..{} exceeds file size {}",
            what,
            offset,
            end,
            data.len()
        )));
    }

    Ok(&data[offset..end])
}

/// Пытается восстановить виртуальный адрес по `<dump>.maps`.
fn virtual_address_for_offset(dump_file: &Path, file_offset: u64) -> Option<u64> {
    let manifest_path = crate::memory::dump::map_path_for(dump_file);
    let content = std::fs::read_to_string(manifest_path).ok()?;

    #[derive(serde::Deserialize)]
    struct Entry {
        start: u64,
        size: u64,
        file_offset: u64,
    }

    let entries: Vec<Entry> = serde_json::from_str(&content).ok()?;
    entries
        .into_iter()
        .find(|entry| {
            file_offset >= entry.file_offset
                && file_offset < entry.file_offset.saturating_add(entry.size)
        })
        .map(|entry| entry.start + (file_offset - entry.file_offset))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ActionType;
    use crate::steps::StepExecutor;
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
    use std::io::Write;

    fn xorshift64(state: &mut u64) -> u64 {
        let mut value = *state;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        *state = value;
        value
    }

    #[test]
    fn bruteforce_finds_chacha20_key_planted_in_dump() {
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64 ^ std::process::id() as u64;
        let key: Vec<u8> = (0..32)
            .map(|_| (xorshift64(&mut seed) >> 24) as u8)
            .collect();
        let nonce_bytes: Vec<u8> = (0..12)
            .map(|_| (xorshift64(&mut seed) >> 24) as u8)
            .collect();
        let plaintext = b"LASTCHANCE-VAULT-V1";

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: b"",
                },
            )
            .expect("encryption should succeed");

        const DUMP_SIZE: usize = 1024 * 1024;
        const KEY_OFFSET: usize = 700_000;

        let mut dump = vec![0u8; DUMP_SIZE];
        for byte in dump.iter_mut().skip(512 * 1024) {
            *byte = (xorshift64(&mut seed) >> 24) as u8;
        }
        dump[KEY_OFFSET..KEY_OFFSET + key.len()].copy_from_slice(&key);

        let mut temp = tempfile::NamedTempFile::new().expect("temp file");
        temp.write_all(&dump).expect("write dump");
        temp.flush().expect("flush dump");

        let mut parameters = HashMap::new();
        parameters.insert(
            "dump_file".to_string(),
            Value::String(temp.path().to_string_lossy().into_owned()),
        );
        parameters.insert(
            "cipher".to_string(),
            Value::String("chacha20-poly1305".to_string()),
        );
        parameters.insert("nonce".to_string(), Value::String(hex::encode(&nonce_bytes)));
        parameters.insert(
            "ciphertext".to_string(),
            Value::String(hex::encode(&ciphertext)),
        );
        parameters.insert("stride".to_string(), Value::Integer(8));
        parameters.insert("min_unique_bytes".to_string(), Value::Integer(20));
        parameters.insert(
            "expected_plaintext_hex".to_string(),
            Value::String(hex::encode(plaintext)),
        );

        let step = StepConfig {
            id: "find_key".to_string(),
            name: "Find key".to_string(),
            action: ActionType::BruteforceAead,
            parameters,
            depends_on: Vec::new(),
            condition: None,
            store_as: Some("found".to_string()),
            timeout: None,
        };

        let mut context = ExecutionContext::new();
        BruteforceAeadStep::new()
            .execute(&step, &mut context)
            .expect("bruteforce step should succeed");

        let found = context.get_variable("found").expect("found variable");
        let Value::Object(fields) = found else {
            panic!("found should be an object");
        };

        assert_eq!(
            fields.get("found").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            fields.get("key_hex").and_then(Value::as_str),
            Some(hex::encode(&key).as_str())
        );
        assert_eq!(
            fields.get("offset").and_then(Value::as_i64),
            Some(KEY_OFFSET as i64)
        );
        assert_eq!(
            context
                .get_variable("found_key")
                .ok()
                .and_then(Value::as_str),
            Some(hex::encode(&key).as_str())
        );
    }

    #[test]
    fn hex_and_base64_decoding_work() {
        let bytes = b"0123456789ab";
        assert_eq!(decode_binary(&hex::encode(bytes), None, "test").unwrap(), bytes);
        assert_eq!(
            decode_binary(&format!("base64:{}", BASE64_STANDARD.encode(bytes)), None, "test")
                .unwrap(),
            bytes
        );
        // Base64 нулевого 12-байтного nonce состоит только из hex-символов.
        assert_eq!(
            decode_binary("AAAAAAAAAAAAAAAA", Some(12), "nonce").unwrap(),
            vec![0u8; 12]
        );
    }

    #[test]
    fn rejects_unsupported_region_filter() {
        assert!(RegionFilter::parse("definitely-not-a-filter").is_err());
    }
}
