# Proteus Framework

**Version:** 1.0.0 "Fulcrum"  
**License:** Source-available under FSL-1.1-ALv2.  
**Status:** Stable Release  

## Overview

Framework Proteus is a declarative analysis framework designed for low-level memory inspection, process auditing, and binary analysis. It features a robust YAML-driven pipeline architecture with embedded LuaJIT scripting support, making it an ideal instrument for analyzing complex software environments, custom runtimes, and proprietary application structures. It also includes forensic primitives for dumping process memory and recovering cryptographic keys (AEAD, AES block modes, and AES round-key schedules) from dump files or live process RAM.

## Core Features

### Declarative Pipeline
- YAML-based configuration
- DAG execution with parallel processing
- Dependency management
- Conditional execution
- Variable interpolation

### Memory Analysis
- AOB (Array of Bytes) pattern scanning
- XOR key detection and analysis
- Entropy-based key discovery
- Heap/stack region analysis with filters (`rw`, `image`, `heap`, `stack`, `thread_stacks`, `anonymous`, `all`)
- Process memory access (Linux `/proc/pid/mem`, Windows `ReadProcessMemory` / `VirtualQueryEx`)
- Process memory dumping to a single binary file with a `.maps` manifest
- Memory dump file analysis
- Live RAM key scanning with a watch loop and module/region filters
- Key recovery by AEAD tag, known plaintext, or AES round-key schedule
- AES-128/192/256 ECB/CBC/CTR, ChaCha20-Poly1305, XChaCha20-Poly1305, AES-128/256-GCM

### UE4/5 Support
- FName parser with pool management
- UObject walker for object traversal
- GNames/GObjects/GWorld signature scanning
- UE context management (UE4/UE5)
- UE4 `.pak` AES-256-ECB and IoStore `.utoc/.ucas` AES-256-CTR key recovery

### Scripting Engines
- LuaJIT integration via mlua
- Python script execution
- Framework API for both languages
- Variable interpolation in scripts
- Binary-safe `read_file` / `write_file` in LuaJIT
- AEAD and AES block-cipher helpers exposed to LuaJIT
- Python bridge with `input_vars` and JSON output

### Process Management
- Process spawning with argument support
- Process termination (Linux signals, Windows `TerminateProcess`)
- PID resolution by name with multiple candidate names
- Wait/poll loop for processes that start after the pipeline
- Windows ToolHelp32 snapshot and Wine/Proton command-line matching

## Installation

```bash
# Clone repository
git clone https://github.com/NablaShell/Framework_Proteus.git
cd Framework_Proteus

# Build
cargo build --release

# Run tests
cargo test
```

## Quick Start

```bash
# Run with configuration
cargo run -- configs/example.yaml

# Or use release binary
./target/release/framework-proteus configs/example.yaml
```

## Example Configuration

```yaml
version: "1.0"
target:
  name: "MyTarget"
  mode: "live"

variables:
  target_path: "/path/to/target"
  pattern: "48 8B ?? ?? 8B 45 ??"

pipeline:
  - id: "start_target"
    action: "spawn_process"
    parameters:
      command: "${target_path}"
      wait: false
    store_as: "pid"

  - id: "wait"
    action: "sleep"
    parameters:
      duration_ms: 2000
    depends_on: ["start_target"]

  - id: "scan"
    action: "scan"
    parameters:
      pid: "${pid}"
      pattern: "${pattern}"
    store_as: "addresses"
    depends_on: ["wait"]

  - id: "analyze"
    action: "script"
    parameters:
      script: |
        local addresses = framework.get_variable("addresses")
        framework.print("Found " .. #addresses .. " matches")
    depends_on: ["scan"]

  - id: "cleanup"
    action: "kill_process"
    parameters:
      pid: "${pid}"
    depends_on: ["analyze"]
```

## Step Types

| Step | Description | Parameters |
|------|-------------|------------|
| `print` | Output message | `message` |
| `system` | Execute command | `command`, `use_shell` |
| `set_variable` | Set context variable | `name`, `value` |
| `get_variable` | Get context variable | `name` |
| `sleep` | Delay execution | `duration_ms` |
| `log` | Log message | `level`, `message` |
| `if` | Conditional check | `condition` |
| `script` | Run Lua script | `script` or `script_path` |
| `scan` | AOB scan | `pattern`, `pid` |
| `scan_xor` | XOR pair scan | `target_value`, `pid` |
| `read_memory` | Read process memory | `address`, `size`, `pid` |
| `write_memory` | Write process memory | `address`, `data`, `pid` |
| `memory_info` | Memory region info | `pid`, `max_display` |
| `memory_regions` | Store a filtered region map | `pid`, `region_filter` |
| `dump_memory` | Dump process memory to a file | `pid`, `output_file`, `region_filter`, `max_size`, `include_maps` |
| `scan_process_key` | Scan live process RAM for a key | `pid`, `cipher`, `verify`, `region_filter`, `watch_seconds`, `interval_ms` |
| `bruteforce_key` | Recover a key from a dump file | `dump_file`, `cipher`, `verify`, `stride`, `ciphertext`, `expected_plaintext`, `iv` |
| `bruteforce_aead` | Recover an AEAD key from a dump file | `dump_file`, `cipher`, `key_size`, `stride`, `nonce`, `ciphertext`, `aad` |
| `spawn_process` | Start process | `command`, `args`, `wait` |
| `run_python` | Run Python script | `script` or `script_path`, `input_vars`, `output_format` |
| `find_process` | Resolve PID by executable name | `name` or `names`, `wait_seconds`, `interval_ms` |
| `kill_process` | Stop process | `pid` |
| `ue_scan` | Scan UE structures | `pid` |
| `ue_walk_objects` | Walk UObjects | `pid`, `max_objects` |

## Framework API

### Lua API

```lua
-- Variables
framework.set_variable(name, value)
framework.get_variable(name)
framework.has_variable(name)

-- Logging
framework.print(message)
framework.log(level, message)

-- System
framework.execute_command(command)
framework.sleep(milliseconds)

-- JSON
framework.json_encode(value)
framework.json_decode(json_string)

-- Time
framework.get_timestamp()

-- Binary-safe files (returns data, nil or nil, err)
framework.read_file(path)
framework.write_file(path, data)

-- AEAD: returns ciphertext (with tag), nil or nil, err
framework.aead_encrypt({
  algorithm = "chacha20-poly1305", -- or xchacha20-poly1305, aes-128-gcm, aes-256-gcm
  key = key,
  nonce = nonce,
  aad = aad,
  plaintext = plaintext,
  encoding = "hex",                -- raw (default), hex or base64
})
framework.aead_decrypt({
  algorithm = "chacha20-poly1305",
  key = key,
  nonce = nonce,
  aad = aad,
  ciphertext = ciphertext,
})

-- AES block modes: aes-128/192/256-ecb|cbc|ctr
framework.block_encrypt({
  algorithm = "aes-256-cbc",
  key = key,
  iv = iv,
  plaintext = plaintext,
})
framework.block_decrypt({
  algorithm = "aes-256-cbc",
  key = key,
  iv = iv,
  ciphertext = ciphertext,
})
```

### Python API

```python
import os
import sys

# Process info
pid = os.getpid()
print(f"PID: {pid}")

# Memory access
with open(f"/proc/{pid}/maps", "r") as f:
    maps = f.read()
```

Variables can be passed to a Python step as a JSON object through `input_vars`.
The payload is available both on stdin and in the `PROTEUS_INPUT` environment
variable. With `output_format: json`, the script's stdout is parsed and stored
as a structured context variable.

```yaml
- id: "analyze"
  action: "run_python"
  parameters:
    input_vars: ["target_pid", "addresses"]
    output_format: "json"
    script: |
      import json, sys
      payload = json.load(sys.stdin)
      print(json.dumps({"pid": payload["target_pid"], "count": len(payload["addresses"])}))
  store_as: "analysis"
```

## Memory Analysis

### AOB Scanning

```yaml
- id: "aob_scan"
  action: "scan"
  parameters:
    pattern: "48 8B ?? ?? 8B 45 ??"  # Wildcards supported
    max_display: 10
```

### XOR Analysis

```yaml
- id: "xor_scan"
  action: "scan_xor"
  parameters:
    target_value: 100  # Find pairs where a XOR b = 100
```

### Entropy Analysis

```python
# Find high-entropy keys (AES etc.)
import math

def entropy(data):
    freq = {}
    for byte in data:
        freq[byte] = freq.get(byte, 0) + 1
    ent = 0
    for count in freq.values():
        p = count / len(data)
        ent -= p * math.log2(p)
    return ent
```

### Memory Dumping

`dump_memory` writes the selected regions into one binary file and, by
default, a `<output>.maps` manifest that maps every region to its offset in
the dump. Unreadable pages are skipped without failing the whole region.

```yaml
- id: "dump"
  action: "dump_memory"
  parameters:
    pid: "${target_pid}"
    output_file: "/tmp/target.dump"
    region_filter: "rw"
    max_size: 0          # 0 = unlimited
    include_maps: true
  store_as: "dump_path"
```

`store_as` receives the dump path as a string; `${dump_path}_stats` receives
an object with `dumped_bytes`, `regions_count`, `selected_regions`,
`truncated` and `manifest`. `last_dump_path` is set for subsequent steps.

### Region Filters

The same filter names are accepted by `dump_memory`, `memory_regions` and
`scan_process_key`:

| Filter | Matches |
|--------|---------|
| `rw` | Readable/writable anonymous regions (default for dumps) |
| `readable`, `writable`, `executable` | Regions with the given permission |
| `image` | File-backed module mappings, excluding system libraries |
| `heap` | `[heap]` plus anonymous writable regions |
| `stack` | `[stack]` / `[stack:<tid>]` |
| `thread_stacks` | `[stack]` plus anonymous rw regions of 64 KiB–32 MiB (Wine/Proton thread stacks) |
| `anonymous` | All readable non-file-backed regions |
| `all` | All readable regions (default for `scan_process_key`) |

### Live Key Scanning

`scan_process_key` reads live process memory and searches it for a key. It
does not require a dump, and it can keep rescanning with a watch loop because
keys often live only for the duration of a decrypt call.

```yaml
- id: "find_aes_key"
  action: "scan_process_key"
  parameters:
    pid: "${target_pid}"
    cipher: "aes-256-ecb"
    verify: "schedule"
    region_filter: "thread_stacks"
    stride: 4
    min_unique_bytes: 16
    chunk_size: 4194304
    watch_seconds: 60
    interval_ms: 100
  store_as: "found"
```

On a hit the step sets `found_key`, `found_key_offset`, `found_key_address`
and `found_key_region`; `found_key_module_offset` is added when the key is
inside the main module. The optional `module` parameter restricts scanning to
a named image.

### Key Recovery from Dumps

`bruteforce_key` slides a window over a dump and verifies each candidate
against a known plaintext block (block ciphers) or an AEAD tag:

```yaml
- id: "recover_key"
  action: "bruteforce_key"
  parameters:
    dump_file: "${dump_path}"
    cipher: "aes-256-ecb"
    verify: "plaintext"
    ciphertext: "/tmp/encrypted_block.bin"
    expected_plaintext_hex: "c1832a9e"   # e.g. UE4 package magic
    stride: 1
```

`bruteforce_aead` is the AEAD-specific variant and takes `nonce`,
`ciphertext` (tag appended), optional `aad`, and `key_size`.

### Verification Modes

| Mode | Requires | Use case |
|------|----------|----------|
| `aead` | `ciphertext`, `nonce` | ChaCha20-Poly1305 or AES-GCM keys |
| `plaintext` | `ciphertext`, `expected_plaintext`/`_hex`, IV for CBC/CTR | Block ciphers without a tag |
| `schedule` | Only the cipher name | AES keys found as expanded round keys, no plaintext needed |

`verify` accepts `aead`, `plaintext` or `schedule` (aliases: `tag`, `known`,
`key_schedule`). Parameters may be placed at the step level or inside a
`verify:` object.

## UE4/5 Analysis

```yaml
pipeline:
  - id: "ue_scan"
    action: "ue_scan"
    parameters:
      pid: "${pid}"

  - id: "ue_walk"
    action: "ue_walk_objects"
    parameters:
      pid: "${pid}"
      max_objects: 1000
    depends_on: ["ue_scan"]
```

UE4 `.pak` files use AES-256-ECB, while IoStore (`.utoc`/`.ucas`) uses
AES-256-CTR. When a key is materialized only during decryption, search for
the expanded round-key schedule instead of a static key:

```yaml
- id: "find_game"
  action: "find_process"
  parameters:
    names: ["Game-Win64-Shipping.exe"]
    wait_seconds: 120
  store_as: "game_pid"

- id: "find_pak_key"
  action: "scan_process_key"
  depends_on: ["find_game"]
  parameters:
    pid: "${game_pid}"
    cipher: "aes-256-ecb"
    verify: "schedule"
    region_filter: "thread_stacks"
    stride: 4
    watch_seconds: 180
  store_as: "pak_key"
```

`verify: schedule` normalizes both encryption schedules and the reversed
schedules produced by OpenSSL/BoringSSL `AES_set_decrypt_key`, so no known
plaintext block is needed.

## Project Structure

```
framework/
├── src/
│   ├── config.rs           # YAML configuration
│   ├── context.rs          # Execution context
│   ├── error.rs            # Error handling
│   ├── executor.rs         # Pipeline executor
│   ├── pipeline.rs         # Pipeline types
│   ├── steps/              # Step implementations
│   │   ├── print.rs
│   │   ├── system.rs
│   │   ├── variables.rs
│   │   ├── control.rs
│   │   ├── condition.rs
│   │   ├── script.rs       # Lua execution
│   │   ├── process.rs      # Process management and find_process
│   │   ├── scan.rs         # AOB/XOR scanning
│   │   ├── memory.rs       # Memory operations
│   │   ├── regions.rs      # memory_regions step
│   │   ├── forensics.rs    # Dump and key-recovery steps
│   │   ├── common.rs       # Shared step helpers
│   │   └── ue_steps.rs     # UE steps
│   ├── memory/             # Memory accessors
│   │   ├── mod.rs          # MemoryBackend trait and region types
│   │   ├── process.rs      # Process memory entry point
│   │   ├── process/
│   │   │   ├── linux.rs    # /proc/<pid>/mem backend
│   │   │   ├── windows.rs  # ReadProcessMemory/VirtualQueryEx backend
│   │   │   └── unsupported.rs
│   │   ├── dump.rs         # Dump files and region filters
│   │   ├── scanner.rs      # Pattern scanner
│   │   ├── aead.rs         # ChaCha20-Poly1305, XChaCha20-Poly1305, AES-GCM
│   │   ├── blockcipher.rs  # AES-ECB/CBC/CTR and key schedules
│   │   └── bruteforce.rs   # Key search jobs and verification
│   ├── luajit_engine/      # LuaJIT integration
│   │   ├── api.rs          # Framework API
│   │   ├── io_crypto.rs    # Binary file and crypto helpers
│   │   └── registry.rs     # Function registration
│   ├── ue/                 # UE4/5 support
│   │   ├── fname.rs        # FName parser
│   │   ├── uobject.rs      # UObject walker
│   │   └── scanner.rs      # UE signatures
│   └── dag/                # DAG execution
│       ├── builder.rs
│       ├── scheduler.rs
│       └── validator.rs
├── configs/                # Example configs
├── tools/                  # Test targets (hackmetarget.c)
├── scripts/                # Lua examples and test scripts
└── tests/                  # Integration tests
```

## Testing

```bash
# All tests
cargo test

# Library tests only
cargo test --lib

# Specific test
cargo test --test ue_test

# With output
cargo test -- --nocapture

# Windows cross-check
cargo check --target x86_64-pc-windows-gnu --all-targets

# Lints
cargo clippy --all-targets
```

The live key scanner can be validated end-to-end against the
`tools/hackmetarget.c` stand. The target derives its key at runtime and keeps
AES-256 round-key schedules on thread stacks; the script builds both binaries,
runs `stream` and `hold` modes, and compares the recovered key and address
with the printed ones. The stand needs a C compiler and OpenSSL development
headers (`libssl-dev` on Debian/Ubuntu).

```bash
./scripts/test_hackmetarget.sh
```

`configs/hackmetarget_scan.yaml` runs the same check through a pipeline, and
`configs/stray_key_scan.yaml` demonstrates scanning a real UE4 game under
Wine/Proton.

## Performance

- Parallel DAG execution via Rayon
- Chunked memory scanning (1 MiB for AOB scans, configurable 4–8 MiB for dumps and key scans)
- Streaming key search over dump windows with `stride` and `min_unique_bytes` prefilters
- Region filters avoid file-backed libraries and unreadable pages
- Efficient pattern matching
- Optimized heap analysis

## Contributing

1. Fork repository
2. Create feature branch
3. Commit changes
4. Push to branch
5. Create Pull Request

## License

Source-available under FSL-1.1-ALv2.
Free for internal use, non-commercial education, and non-commercial research.
Converts to Apache 2.0 after two years.

Commercial use as a competing product requires a separate license.

## Contact

- Issues: GitHub Issues
- Security: nabla.shell@proton.me
