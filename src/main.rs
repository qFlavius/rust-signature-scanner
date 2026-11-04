mod find;
mod signature;

use find::find_files;
use signature::Signature;

use std::env;
use std::fs;
use std::path::PathBuf;

use std::fs::File;
use std::io::Read;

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

fn read_u32(file: &mut File) -> Result<u32, String> {
    let mut bytes = [0u8; 4];
    match file.read_exact(&mut bytes) {
        Ok(()) => {}
        Err(error) => return Err(error.to_string()),
    }

    let count = u32::from_le_bytes(bytes);

    Ok(count)
}

fn read_bool(file: &mut File) -> Result<bool, String> {
    let mut bytes = [0u8; 1];
    match file.read_exact(&mut bytes) {
        Ok(()) => {}
        Err(error) => return Err(error.to_string()),
    }

    let value: bool = bytes[0] != 0;

    Ok(value)
}

fn read_string(file: &mut File) -> Result<String, String> {
    let lenght = read_u32(file)?;
    let lenght = match usize::try_from(lenght) {
        Ok(lenght) => lenght,
        Err(error) => return Err(error.to_string()),
    };
    let mut bytes = vec![0u8; lenght];
    match file.read_exact(&mut bytes) {
        Ok(()) => {}
        Err(error) => return Err(error.to_string()),
    }

    let text = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(error) => return Err(error.to_string()),
    };
    Ok(text)
}

fn find_cvd() -> Result<PathBuf, String> {
    let exe_path = match env::current_exe() {
        Ok(path) => path,
        Err(error) => return Err(error.to_string()),
    };

    let exe_dir = match exe_path.parent() {
        Some(dir) => dir,
        None => return Err(String::from("Cannot find executable directory")),
    };

    let cvd_path = exe_dir.join("signatures.cvd");
    Ok(cvd_path)
}

fn load_signatures() -> Result<Vec<Signature>, String> {
    let path = find_cvd()?;
    let mut signatures = Vec::new();
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(error) => return Err(error.to_string()),
    };
    let number_of_signatures = read_u32(&mut file)?;

    for _ in 0..number_of_signatures {
        let mut signature = Signature {
            name: String::new(),
            sigs: Vec::new(),
            ignore_case: false,
        };
        signature.name = read_string(&mut file)?;
        signature.ignore_case = read_bool(&mut file)?;
        let number_of_sigs = read_u32(&mut file)?;
        for _ in 0..number_of_sigs {
            let sig = read_string(&mut file)?;
            signature.sigs.push(sig);
        }
        signatures.push(signature);
    }

    Ok(signatures)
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

fn scan(files: &[PathBuf], signatures: &[Signature]) -> Vec<ScanResult> {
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

    //let sigs = load_signatures_hardcoded();
    let sigs = match load_signatures() {
        Ok(sigs) => sigs,
        Err(error) => {
            eprintln!("{}", error);
            std::process::exit(1);
        }
    };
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
