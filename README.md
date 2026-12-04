# Rust Signature Scanner

A command-line, signature-based file scanner written in Rust (Edition 2024). It searches files for predefined byte sequences, using **Aho–Corasick** for multi-pattern matching, **Rayon** for parallel file scanning and **Wax** for glob-based file discovery.

The project demonstrates file processing, binary serialization and deserialization, pattern matching, multithreading, error handling and automated integration testing in Rust. It is an educational project, not a replacement for a production antivirus.

## Features

- Scan individual files, recursively scan directories, or select files using glob expressions.
- Read file contents as raw bytes, without requiring valid UTF-8 text.
- Define signatures in human-readable TOML files and compile them into a binary signature database at build time.
- Load `signatures.cvd` at runtime from the executable's directory.
- Search multiple patterns using Aho–Corasick, including overlapping matches and shared patterns.
- Support case-sensitive and ASCII case-insensitive signatures.
- Report a detection only when every pattern of a signature is present in the same file.
- Scan files in parallel using a configurable Rayon thread pool.
- Validate the structure of the binary signature database before scanning.
- Report detections, failed files, scan statistics and meaningful exit codes.
- Provide a command-line help message and automated integration tests.

## Getting started

### Prerequisites

- A stable Rust toolchain supporting Edition 2024, installed through [rustup](https://rustup.rs/).
- Cargo, Git, and a suitable native linker. On Windows with the MSVC toolchain, install the Visual Studio C++ Build Tools or the Desktop development with C++ workload.

The project has been tested on Windows 11. The following commands are intended for Windows PowerShell or Command Prompt, unless otherwise specified.

### Clone and build

```sh
git clone https://github.com/qFlavius/rust-signature-scanner.git
cd rust-signature-scanner
cargo build
cargo build --release
```

The release build is recommended for scanning performance. In the standard Cargo directory layout, the build script automatically generates the signature database next to the executable:

```text
target/
├── debug/
│   ├── scan.exe
│   └── signatures.cvd
└── release/
    ├── scan.exe
    └── signatures.cvd
```

Keep `scan.exe` and `signatures.cvd` together when moving the application to another directory. The scanner locates the database relative to the executable, not relative to the current working directory.

## Usage

```text
scan.exe <target> [threads]
scan.exe -f <target> [-t <threads>]
scan.exe -h
scan.exe --help
```

| Argument                     | Description                                                                |
| ---------------------------- | -------------------------------------------------------------------------- |
| `<target>` / `-f <target>`   | File path, directory path or glob expression.                              |
| `[threads]` / `-t <threads>` | Positive integer specifying the number of worker threads. Default: `1`.    |
| `-h`, `--help`               | Display usage information and exit without loading the signature database. |

Relative paths are resolved from the current working directory. Quote paths containing spaces and glob expressions to prevent interpretation by the shell.

### Run through Cargo

```sh
# Display help
cargo run --release -- --help

# Scan one file
cargo run --release -- "tests/fixtures/file1.exe"

# Scan a directory recursively using four threads
cargo run --release -- "tests/fixtures" 4

# Use named arguments
cargo run --release -- -f "tests/fixtures" -t 4

# Scan .exe files recursively using eight threads
cargo run --release -- -f "tests/fixtures/**/*.exe" -t 8
```

### Run the executable directly

From the repository root on Windows:

```powershell
.\target\release\scan.exe --help
.\target\release\scan.exe "tests\fixtures\file1.exe" 1
.\target\release\scan.exe "tests\fixtures" 4
.\target\release\scan.exe -f "tests\fixtures\**\*.exe" -t 8
```

### Glob expressions

The scanner uses the Wax library. The following examples are covered by the integration tests (paths are relative to the repository root):

| Glob expression                | Meaning                                           | Files | Detections |
| ------------------------------ | ------------------------------------------------- | ----: | ---------: |
| `tests/fixtures/*.exe`         | `.exe` files in the specified directory           |     3 |          3 |
| `tests/fixtures/**/*.exe`      | `.exe` files in the directory and its descendants |     4 |          4 |
| `tests/fixtures/*.{exe,dll}`   | `.exe` or `.dll` files in the specified directory |     4 |          3 |
| `tests/fixtures/file[0-9].exe` | Names with one digit after `file`                 |     2 |          2 |
| `tests/fixtures/abc*test*.exe` | Names starting with `abc` and containing `test`   |     1 |          1 |
| `tests/fixtures/*.xyz`         | Valid expression with no matching files           |     0 |          0 |

The counts above assume the two original signature definitions and the bundled fixtures are unchanged. Glob expressions select file paths; signature patterns search the contents of those files.

### Example output

Running `cargo run --release -- "tests/fixtures" 4` produces output similar to:

```text
Scanning: tests/fixtures
Threads: 4
Found 7 files
Found 5 detections
Detected: Trojan.BlaBlaBla in tests/fixtures/abc123test456.exe
Detected: Trojan.BlaBlaBla in tests/fixtures/file1.exe
Detected: Trojan.Flavius in tests/fixtures/file2.exe
Detected: Trojan.BlaBlaBla in tests/fixtures/subdir/nested.exe
Detected: Trojan.Flavius in tests/fixtures/subdir/nested.txt

Scan summary:
  Total files: 7
  Scanned files: 7
  Failed files: 0
  Detections: 5
Scan status: COMPLETE
```

Path separators and detection order may vary. A detection represents a matching file–signature pair, not an individual pattern occurrence or a unique infected file. A file matching two signatures produces two detections.

### Exit codes

| Code | Meaning                                                                                                                 |
| ---: | ----------------------------------------------------------------------------------------------------------------------- |
|  `0` | Scan completed without file-reading errors, or help was displayed.                                                      |
|  `1` | Invalid arguments, invalid target, file-discovery failure, missing or invalid CVD, or scan initialization failure.      |
|  `2` | One or more discovered files could not be read (`PARTIAL`). Detected signatures from readable files are still reported. |

Exit code `0` does **not** mean that no signatures were detected. A valid glob with no matches also completes successfully. The presence of a matching signature is reported separately from scan completion status.

## Signature definitions

Signature definitions are stored in `signature/`. Each `.toml` file defines one signature using the `[Sig]` table.

Example from `signature/trojan.blablabla.toml`:

```toml
[Sig]
Name = "Trojan.BlaBlaBla"
Sigs = ["abc", "ip@127.0.0.1", "test"]
ignore_case = true
```

| Field         | Type             | Description                                                          |
| ------------- | ---------------- | -------------------------------------------------------------------- |
| `Name`        | String           | Non-blank name reported when the signature matches.                  |
| `Sigs`        | Array of strings | Non-empty list of non-empty literal patterns.                        |
| `ignore_case` | Boolean          | `false` for exact byte matching; `true` to ignore ASCII letter case. |

A file matches this example only if it contains all three patterns. They may occur anywhere in the file, in any order, and need not be adjacent. Repeated occurrences do not produce additional detections for the same signature. Patterns are literal strings encoded as UTF-8 bytes, not regular expressions; case-insensitive matching is ASCII-only.

To add a signature, create a new `.toml` file in `signature/` and rebuild:

```sh
cargo build --release
```

Cargo is instructed to rerun the build script when the signature directory changes. Invalid definitions cause the build to fail. Test-only definitions in `tests/aho_signatures/` are not included in the normal database.

## Binary signature database (CVD)

The project uses a custom binary format named `signatures.cvd`. The `build.rs` script recursively discovers TOML files, sorts their paths for deterministic serialization, validates their contents and writes the database in the corresponding Cargo profile directory. TOML parsing is therefore performed at build time, not during scanning.

The database contains the following fields, in order:

```text
u32  signature_count

For each signature:
    u32  name_length
    [u8] name_bytes
    u8   ignore_case
    u32  pattern_count

    For each pattern:
        u32  pattern_length
        [u8] pattern_bytes
```

All `u32` values are encoded in little-endian order. String lengths are byte counts, not character counts, and string contents are UTF-8 encoded. The boolean field is represented by `0` (false) or `1` (true).

At runtime, `load_signatures()` deserializes the database. It validates counts, available bytes before string allocation, UTF-8 encoding, non-empty names and patterns, boolean values, and trailing bytes. The maximum accepted CVD file size is 128 MiB.

The CVD stores signature definitions, not precompiled Aho–Corasick automata. Those automata are constructed at runtime after loading the CVD. This custom format is not the ClamAV CVD format.

## Architecture and algorithms

### Processing pipeline

```mermaid
flowchart TD
    A[TOML signature files] --> B[build.rs: validate and serialize]
    B --> C[signatures.cvd]
    C --> D[Load and validate signatures]
    E[CLI target and thread count] --> D
    D --> F[Discover matching files]
    F --> G[Compile Aho-Corasick automata]
    G --> H[Rayon thread pool]
    H --> I[Scan file bytes and evaluate signatures]
    I --> J[Collect detections and file errors]
    J --> K[Print scan summary and exit code]
```

### 1. Recursive file discovery and glob matching

`src/find.rs` first checks whether the supplied target is a file or a directory. A file is added directly to the list; a directory is traversed recursively with `std::fs::read_dir`, using depth-first traversal through subdirectories.

If the target is a glob expression, the scanner separates its fixed directory prefix from the pattern, validates the base directory, constructs a `wax::Glob` and walks matching entries. Only regular-file entries are added to the result. Discovery errors are propagated instead of being silently treated as empty results.

### 2. Aho–Corasick multi-pattern matching

Aho–Corasick is a string-search algorithm designed to find multiple patterns during a traversal of the input. Conceptually, it builds a trie of pattern prefixes, failure transitions to fall back to matching suffixes, and output information indicating completed patterns. It avoids starting a separate search for every pattern at every byte position.

The project integrates the algorithm through the `aho-corasick` crate, rather than implementing the automaton from scratch. `compile_signatures()` builds up to two shared matchers before scanning any files:

- A case-sensitive matcher for exact byte comparisons.
- An ASCII case-insensitive matcher for signatures with `ignore_case = true`.

Patterns are deduplicated within each group using `HashMap<String, usize>`. Case-insensitive patterns are normalized to ASCII lowercase. Each signature retains the identifiers of its required patterns, allowing a shared pattern to be searched once per matching group.

For each file, `find_matches()` uses `MatchKind::Standard` and `find_overlapping_iter()` to record matching pattern identifiers in a `Vec<bool>`. The search can stop early when every unique pattern in that matcher has been found.

For example, if a signature requires `abcd` and `bcd`, the input `abcd` satisfies both requirements, even though the occurrences overlap.

After the matching passes, the scanner checks every signature's requirements. All required pattern identifiers must be marked as found before a detection is emitted. This also prevents partial matches from being reported as complete signatures.

For the classical algorithm, matching a file of `n` bytes takes time proportional to `n + z`, where `z` is the number of reported pattern occurrences. This implementation may perform up to two matching passes per file, followed by signature-requirement checks. Automaton construction, file I/O and result processing also contribute to the total runtime. No measured speedup over the previous search implementation is claimed.

### 3. Parallel scanning with Rayon

`scan()` creates a local Rayon thread pool with the requested number of worker threads using `ThreadPoolBuilder`. File paths are processed through `par_iter().map(...)`, and Rayon schedules the independent file-scanning tasks across the workers.

The compiled matchers and signature definitions are shared immutably across tasks. Each task reads its own file and maintains its own match state and detection results. Once all tasks finish, the main scan function aggregates successful detections and failed-file records into a `ScanReport`.

Parallelism operates across files, not across chunks of a single file. Increasing the number of threads can improve throughput when scanning multiple files, but the actual performance depends on the workload, storage speed, memory and available CPU resources.

### 4. Error handling and reporting

The scanner uses Rust's `Result` type to propagate recoverable errors. File-discovery and initialization errors terminate the scan with exit code `1`. Individual file-reading failures are collected separately, allowing other files to be scanned. The final report distinguishes `COMPLETE` from `PARTIAL` and retains successful detections even when some files cannot be read.

## Project structure

```text
rust-signature-scanner/
├── src/
│   ├── main.rs          # CLI, CVD loading and scan reporting
│   ├── find.rs          # Recursive file discovery and glob matching
│   ├── scanner.rs       # Aho-Corasick, Rayon and result aggregation
│   └── signature.rs     # Shared Signature data structure
├── signature/
│   ├── trojan.blablabla.toml
│   └── trojan.flavius.toml
├── tests/
│   ├── fixtures/        # Standard scan and glob fixtures
│   ├── aho_cases/       # Multi-pattern matching fixtures
│   ├── aho_signatures/  # Test-only signature definitions
│   └── integration.rs   # Automated integration tests
├── build.rs             # TOML-to-CVD compiler
├── Cargo.toml           # Package configuration and dependencies
├── Cargo.lock           # Locked dependency versions
├── .gitignore           # Excludes generated target/ artifacts
└── README.md
```

## Dependencies

| Crate                                                 | Version requirement | Purpose                                                     |
| ----------------------------------------------------- | ------------------- | ----------------------------------------------------------- |
| [aho-corasick](https://crates.io/crates/aho-corasick) | `1.1.5`             | Multi-pattern byte matching                                 |
| [rayon](https://crates.io/crates/rayon)               | `1.12.0`            | Parallel file scanning                                      |
| [wax](https://crates.io/crates/wax)                   | `0.7.0`             | Glob parsing and filesystem traversal                       |
| [toml](https://crates.io/crates/toml)                 | `1.2.0`             | Signature parsing in the build script and integration tests |

Wax is used as both a regular and a build dependency. TOML is a build and development dependency. Exact resolved versions are recorded in `Cargo.lock`.

## Testing

### Code quality checks

```sh
cargo fmt --check
cargo check
cargo clippy --all-targets
```

### Automated tests

```sh
cargo test
cargo test --release
```

To run only the integration suite or a specific test:

```sh
cargo test --test integration
cargo test --test integration test_aho_corasick
cargo test --test integration test_invalid_cvd
cargo test --test integration -- --nocapture
```

The integration tests execute the actual scanner. Each test uses an isolated temporary copy of the executable and CVD, allowing malformed or alternative signature databases to be tested without modifying the normal database.

| Integration test            | Coverage                                                        |
| --------------------------- | --------------------------------------------------------------- |
| `test_help`                 | Help output and operation without a CVD                         |
| `test_directory_scanning`   | Recursive scanning with 1, 2, 4 and 8 threads                   |
| `test_cli_argument_formats` | Positional and named arguments, default thread count            |
| `test_glob_patterns`        | Six glob expressions, including a no-match case                 |
| `test_aho_corasick`         | Overlapping patterns, case sensitivity and shared patterns      |
| `test_invalid_arguments`    | Missing arguments, invalid thread count and unknown options     |
| `test_invalid_targets`      | Nonexistent paths and malformed glob expressions                |
| `test_invalid_cvd`          | Seven malformed database cases                                  |
| `test_partial_scan`         | File-sharing lock, partial scan and successful retry on Windows |

The latest tested implementation passed all nine integration tests in both Debug and Release on Windows 11 (`9 passed; 0 failed` in each profile). The partial-scan test is Windows-specific; other platforms omit that test. The fixtures with `.exe` and `.dll` extensions are synthetic test data, not actual malware or executable programs.

## Troubleshooting and limitations

- **Missing `signatures.cvd`:** keep it next to the executable. If it was manually deleted from `target/`, Cargo may not rerun an otherwise up-to-date build script. Use `cargo clean` followed by `cargo build --release` (or `cargo build` for Debug) to regenerate the artifacts.
- **Database generation:** the current build script derives the profile directory from the standard `OUT_DIR` layout and writes outside `OUT_DIR` to place the CVD beside the executable. This is intentional for the tested configuration but may need adjustment for nonstandard Cargo build layouts.
- **Memory usage:** each file is loaded fully into memory. Several large files scanned concurrently can require substantial RAM. Streaming or chunk-based scanning is not implemented.
- **Matching scope:** case-insensitive matching covers ASCII letters only. The scanner searches literal byte sequences; it does not unpack archives, decode obfuscated content or analyze program behavior.
- **Filesystem scope:** recursive directory traversal does not generally follow symbolic links encountered within directories.
- **Database integrity:** CVD validation is structural. There is no cryptographic integrity check, authentication or explicit format-version field.
- **Detection scope:** the supplied signatures are illustrative. A match is not proof of malware, and no matches do not establish that a file is safe. The scanner only reports detections; it does not quarantine or remove files.

## References

- [Rust documentation](https://doc.rust-lang.org/)
- [Cargo build scripts](https://doc.rust-lang.org/cargo/reference/build-scripts.html)
- [Aho–Corasick crate documentation](https://docs.rs/aho-corasick/)
- [Rayon crate documentation](https://docs.rs/rayon/)
- [Wax crate documentation](https://docs.rs/wax/)
- [TOML crate documentation](https://docs.rs/toml/)

# Rust signature scanner
