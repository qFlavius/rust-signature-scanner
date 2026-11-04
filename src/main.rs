use std::env;
use std::fs;
use std::path::{Path, PathBuf};

struct Args {
    target: String,
    threads: u32,
}

const DEBUG_ME: bool = false;

fn parse_args() -> Result<Args, String> {
    let argv: Vec<String> = env::args().collect();
    let mut target: Option<String> = None;
    let mut threads: Option<u32> = None;

    fn parse_threads(value: &str) -> Result<u32, String> {
        match value.parse::<u32>() {
            Ok(n) if n > 0 => Ok(n),
            _ => Err(String::from("Invalid number of threads")),
        }
    }

    let mut i = 1;
    while i < argv.len() {
        match argv[i].as_str() {
            "-f" => {
                if target.is_some() {
                    return Err(String::from("Target already specified"));
                }
                i += 1;
                if i >= argv.len() || argv[i].starts_with('-') {
                    return Err(String::from("Missing target after -f"));
                }
                target = Some(argv[i].clone());
            }

            "-t" => {
                if threads.is_some() {
                    return Err(String::from("Threads already specified"));
                }
                i += 1;
                if i >= argv.len() {
                    return Err(String::from("Missing thread cout after -t"));
                }
                threads = Some(parse_threads(&argv[i])?);
            }

            value => {
                if value.starts_with('-') {
                    return Err(format!("Unknown option: {}", value));
                }
                if target.is_none() {
                    target = Some(value.to_string());
                } else {
                    return Err(String::from("Too many arguments"));
                }
            }
        }
        i += 1;
    }
    let target = target.ok_or("Missing target")?;
    let threads = threads.unwrap_or(1);

    Ok(Args { target, threads })
}

#[derive(Debug)]
struct Signatures {
    name: String,
    sigs: Vec<String>,
    ignore_case: bool,
}

fn load_signatures() -> Vec<Signatures> {
    let signatures = vec![Signatures {
        name: String::from("Trojan.BlaBlaBla"),
        sigs: vec![
            String::from("abc"),
            String::from("ip@127.0.0.1"),
            String::from("test"),
        ],
        ignore_case: true,
    }];
    signatures
}

fn collect_files(dir: &Path, files: &mut Vec<PathBuf>) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return,
    };

    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(_) => continue,
        };
        let path = entry.path();

        if file_type.is_file() {
            files.push(path);
        } else if file_type.is_dir() {
            collect_files(&path, files);
        }
    }
}

fn find_files(target: &str) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = Vec::new();
    let path = Path::new(target);

    if path.is_file() {
        files.push(path.to_path_buf());
    } else if path.is_dir() {
        collect_files(path, &mut files);
    }
    files
}

#[derive(Debug)]
struct ScanResult {
    path: PathBuf,
    signature: String,
}

fn contains_signature(data: &[u8], pattern: &[u8], ignore_case: bool) -> bool {
    if pattern.len() > data.len() {
        return false;
    }
    let end = data.len() - pattern.len();

    for i in 0..=end {
        let current = &data[i..i + pattern.len()];
        if ignore_case {
            if current.eq_ignore_ascii_case(pattern) {
                return true;
            }
        } else {
            if current == pattern {
                return true;
            }
        }
    }
    false
}

fn scan(files: &[PathBuf], signatures: &[Signatures]) -> Vec<ScanResult> {
    let mut results: Vec<ScanResult> = Vec::new();
    for path in files {
        let data = match fs::read(path) {
            Ok(data) => data,
            Err(error) => {
                eprintln!("Cannot read {}: {}", path.display(), error);
                continue;
            }
        };

        for signature in signatures {
            let mut found_all = true;

            for sig in &signature.sigs {
                let pattern = sig.as_bytes();

                if !contains_signature(&data, pattern, signature.ignore_case) {
                    found_all = false;
                    break;
                }
            }
            if found_all {
                results.push(ScanResult {
                    path: path.clone(),
                    signature: signature.name.clone(),
                });
            }
        }
    }
    results
}

fn main() {
    let args = match parse_args() {
        Ok(args) => args,
        Err(error) => {
            eprintln!("{}", error);
            eprintln!("Usage: scan.exe -f <target> -t <threads>");
            std::process::exit(1);
        }
    };

    println!("Args: target={} threads={}", args.target, args.threads);

    let sigs = load_signatures();
    println!("Sigs: {:?}", sigs);

    let files = find_files(&args.target);

    println!("Found {} files", files.len());

    if DEBUG_ME {
        for file in &files {
            println!("  - {}", file.display());
        }
    }

    let results = scan(&files, &sigs);

    println!("Found {} detections", results.len());

    for result in &results {
        println!(
            "Detected: {} in {}",
            result.signature,
            result.path.display()
        );
    }
}
