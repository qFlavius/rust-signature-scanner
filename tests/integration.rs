use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEST_ID: AtomicUsize = AtomicUsize::new(0);

struct TestScanner {
    directory: PathBuf,
    executable: PathBuf,
    cvd: PathBuf,
}

impl TestScanner {
    fn new() -> Self {
        let source_exe = Path::new(env!("CARGO_BIN_EXE_scan"));

        let source_cvd = source_exe.parent().unwrap().join("signatures.cvd");

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();

        let id = TEST_ID.fetch_add(1, Ordering::Relaxed);

        let directory = std::env::temp_dir().join(format!(
            "rust-scanner-test-{}-{}-{}",
            std::process::id(),
            timestamp,
            id
        ));

        fs::create_dir_all(&directory).unwrap();

        let executable = directory.join(source_exe.file_name().unwrap());
        let cvd = directory.join("signatures.cvd");

        fs::copy(source_exe, &executable).expect("Cannot copy scanner executable");

        fs::copy(&source_cvd, &cvd).expect("Cannot copy original CVD");

        Self {
            directory,
            executable,
            cvd,
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(&self.executable)
            .args(args)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .output()
            .expect("Cannot execute scanner")
    }

    fn replace_cvd(&self, data: &[u8]) {
        fs::write(&self.cvd, data).unwrap();
    }
}

impl Drop for TestScanner {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

fn aho_cases_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("aho_cases")
}

fn output_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn error_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_complete(output: &Output, files: usize, detections: usize) -> String {
    let stdout = output_text(output);
    let stderr = error_text(output);

    assert!(output.status.success(), "Scan failed:\n{stdout}\n{stderr}");

    assert!(stdout.contains(&format!("Found {} files", files)));
    assert!(stdout.contains(&format!("Found {} detections", detections)));
    assert!(stdout.contains(&format!("Scanned files: {}", files)));
    assert!(stdout.contains("Failed files: 0"));
    assert!(stdout.contains("Scan status: COMPLETE"));

    let detection_lines = stdout
        .lines()
        .filter(|line| line.starts_with("Detected: "))
        .count();

    assert_eq!(detection_lines, detections);

    stdout
}

fn write_u32(data: &mut Vec<u8>, value: usize) {
    let value = u32::try_from(value).unwrap();
    data.extend_from_slice(&value.to_le_bytes());
}

fn write_string(data: &mut Vec<u8>, value: &str) {
    write_u32(data, value.len());
    data.extend_from_slice(value.as_bytes());
}

fn make_cvd(name: &str, patterns: &[&str], ignore_case: u8) -> Vec<u8> {
    let mut data = Vec::new();

    write_u32(&mut data, 1);
    write_string(&mut data, name);
    data.push(ignore_case);

    write_u32(&mut data, patterns.len());

    for pattern in patterns {
        write_string(&mut data, pattern);
    }

    data
}

fn build_aho_test_cvd() -> Vec<u8> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("aho_signatures");

    let mut paths: Vec<PathBuf> = fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "toml"))
        .collect();

    paths.sort();

    assert_eq!(paths.len(), 5);

    let mut data = Vec::new();

    write_u32(&mut data, paths.len());

    for path in paths {
        let content = fs::read_to_string(&path).unwrap();
        let document = content.parse::<toml::Table>().unwrap();

        let signature = document.get("Sig").unwrap().as_table().unwrap();

        let name = signature.get("Name").unwrap().as_str().unwrap();

        let ignore_case = signature.get("ignore_case").unwrap().as_bool().unwrap();

        let patterns = signature.get("Sigs").unwrap().as_array().unwrap();

        write_string(&mut data, name);
        data.push(u8::from(ignore_case));

        write_u32(&mut data, patterns.len());

        for pattern in patterns {
            write_string(&mut data, pattern.as_str().unwrap());
        }
    }

    data
}

#[test]
fn test_help() {
    let scanner = TestScanner::new();

    // Help must work even without a CVD file.
    fs::remove_file(&scanner.cvd).unwrap();

    for option in ["-h", "--help"] {
        let output = scanner.run(&[option]);
        let stdout = output_text(&output);

        assert_eq!(output.status.code(), Some(0));
        assert!(stdout.contains("Rust Signature Scanner"));
        assert!(stdout.contains("Usage:"));
        assert!(stdout.contains("Exit codes:"));
    }
}

#[test]
fn test_directory_scanning() {
    let scanner = TestScanner::new();
    let target = fixtures_dir();
    let target = target.to_string_lossy().into_owned();

    for threads in ["1", "2", "4", "8"] {
        let output = scanner.run(&[&target, threads]);
        let stdout = assert_complete(&output, 7, 5);

        assert!(stdout.contains("Trojan.BlaBlaBla"));
        assert!(stdout.contains("Trojan.Flavius"));
    }
}

#[test]
fn test_cli_argument_formats() {
    let scanner = TestScanner::new();
    let target = fixtures_dir();
    let target = target.to_string_lossy().into_owned();

    // Positional arguments
    let output = scanner.run(&[&target, "4"]);
    let stdout = assert_complete(&output, 7, 5);

    assert!(stdout.contains("Threads: 4"));

    // Named arguments
    let output = scanner.run(&["-f", &target, "-t", "4"]);
    let stdout = assert_complete(&output, 7, 5);

    assert!(stdout.contains("Threads: 4"));

    // Default thread count
    let output = scanner.run(&[&target]);
    let stdout = assert_complete(&output, 7, 5);

    assert!(stdout.contains("Threads: 1"));
}

#[test]
fn test_glob_patterns() {
    let scanner = TestScanner::new();

    let cases = [
        ("*.exe", 3, 3),
        ("**/*.exe", 4, 4),
        ("*.{exe,dll}", 4, 3),
        ("file[0-9].exe", 2, 2),
        ("abc*test*.exe", 1, 1),
        ("*.xyz", 0, 0),
    ];

    for (pattern, files, detections) in cases {
        let target = fixtures_dir().join(pattern);
        let target = target.to_string_lossy().into_owned();

        let output = scanner.run(&["-f", &target, "-t", "4"]);

        assert_complete(&output, files, detections);
    }
}

#[test]
fn test_aho_corasick() {
    let scanner = TestScanner::new();

    scanner.replace_cvd(&build_aho_test_cvd());

    let cases: [(&str, &[&str]); 8] = [
        ("overlap.txt", &["Test.Overlap"]),
        ("case_upper.txt", &[]),
        ("case_lower.txt", &["Test.CaseSensitive"]),
        ("ignore_case.txt", &["Test.CaseInsensitive"]),
        ("shared_one.txt", &["Test.SharedOne"]),
        ("shared_two.txt", &["Test.SharedTwo"]),
        ("shared_both.txt", &["Test.SharedOne", "Test.SharedTwo"]),
        ("shared_none.txt", &[]),
    ];

    let directory = aho_cases_dir();

    let mut expected_detections = Vec::new();

    for &(file, names) in &cases {
        for &name in names {
            expected_detections.push(format!(
                "Detected: {} in {}",
                name,
                directory.join(file).display()
            ));
        }
    }

    expected_detections.sort();

    for threads in ["1", "4", "8"] {
        let target = directory.to_string_lossy().into_owned();

        let output = scanner.run(&[&target, threads]);
        let stdout = assert_complete(&output, 8, 7);

        let mut actual_detections: Vec<String> = stdout
            .lines()
            .filter(|line| line.starts_with("Detected: "))
            .map(str::to_string)
            .collect();

        actual_detections.sort();

        assert_eq!(actual_detections, expected_detections);
    }

    // Check every special case individually.
    for &(file, names) in &cases {
        let path = directory.join(file);
        let target = path.to_string_lossy().into_owned();

        let output = scanner.run(&[&target, "1"]);
        let stdout = assert_complete(&output, 1, names.len());

        for &name in names {
            let expected = format!("Detected: {} in {}", name, path.display());

            assert!(stdout.contains(&expected));
        }
    }
}

#[test]
fn test_invalid_arguments() {
    let scanner = TestScanner::new();

    let cases: &[&[&str]] = &[
        &[],
        &["--unknown"],
        &["-f"],
        &["-f", "tests/fixtures", "-t"],
        &["tests/fixtures", "0"],
        &["tests/fixtures", "4", "-t", "8"],
    ];

    for args in cases {
        let output = scanner.run(args);

        assert_eq!(output.status.code(), Some(1));

        let stderr = error_text(&output);

        assert!(stderr.contains("Error:"));
        assert!(stderr.contains("Run scan.exe --help"));
    }
}

#[test]
fn test_invalid_targets() {
    let scanner = TestScanner::new();

    let targets = [
        fixtures_dir().join("missing"),
        fixtures_dir().join("missing").join("*.exe"),
        fixtures_dir().join("[abc.exe"),
    ];

    for target in targets {
        let target = target.to_string_lossy().into_owned();

        let output = scanner.run(&[&target, "1"]);

        assert_eq!(output.status.code(), Some(1));
        assert!(error_text(&output).contains("Failed to find files"));
    }
}

#[test]
fn test_invalid_cvd() {
    let scanner = TestScanner::new();

    let original = fs::read(&scanner.cvd).unwrap();

    let mut extra_bytes = original.clone();
    extra_bytes.extend_from_slice(&[0xAA, 0xBB]);

    let cases = [
        (vec![0, 0, 0, 0], "CVD contains no signatures"),
        (vec![1, 0, 0, 0, 10, 0, 0, 0], "Invalid signature count"),
        (extra_bytes, "Unexpected extra bytes"),
        (make_cvd("", &["abc"], 1), "Empty signature name"),
        (make_cvd("Test.Empty", &[], 1), "Empty signature"),
        (make_cvd("Test.EmptyPattern", &[""], 1), "Empty pattern"),
        (
            make_cvd("Test.InvalidBool", &["abc"], 2),
            "Invalid boolean value",
        ),
    ];

    for (data, expected_error) in cases {
        scanner.replace_cvd(&data);

        let output = scanner.run(&["tests/fixtures", "1"]);

        assert_eq!(output.status.code(), Some(1));

        let stderr = error_text(&output);

        assert!(
            stderr.contains(expected_error),
            "Expected: {}\nActual: {}",
            expected_error,
            stderr
        );
    }
}

#[cfg(windows)]
#[test]
fn test_partial_scan() {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;

    let scanner = TestScanner::new();

    let directory = scanner.directory.join("samples");
    fs::create_dir_all(&directory).unwrap();

    let infected = directory.join("infected.txt");
    let blocked = directory.join("blocked.txt");

    fs::write(&infected, b"abc ip@127.0.0.1 test").unwrap();
    fs::write(&blocked, b"clean file").unwrap();

    // Prevent the scanner from opening blocked.txt.
    let handle = OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&blocked)
        .unwrap();

    let target = directory.to_string_lossy().into_owned();

    let output = scanner.run(&[&target, "4"]);

    assert_eq!(output.status.code(), Some(2));

    let stdout = output_text(&output);
    let stderr = error_text(&output);

    assert!(stdout.contains("Found 2 files"));
    assert!(stdout.contains("Found 1 detections"));
    assert!(stdout.contains("Scanned files: 1"));
    assert!(stdout.contains("Failed files: 1"));
    assert!(stdout.contains("Scan status: PARTIAL"));

    assert!(stderr.contains("blocked.txt"));

    drop(handle);

    // After unlocking, the scan must complete normally.
    let output = scanner.run(&[&target, "4"]);

    assert_complete(&output, 2, 1);
}
