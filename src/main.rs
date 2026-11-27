mod find;
mod scanner;
mod signature;

use find::find_files;
use scanner::scan;
use signature::Signature;

use std::env;
use std::fs::File;
use std::io::{Read, Seek};
use std::path::PathBuf;

struct Args {
    target: String,
    threads: u32,
}

const DEBUG_ME: bool = false;
const MAX_CVD_SIZE: u64 = 128 * 1024 * 1024;

fn print_usage() {
    println!("Rust Signature Scanner");
    println!();
    println!("Usage:");
    println!("  scan.exe <target> [threads]");
    println!("  scan.exe -f <target> [-t <threads>]");
    println!("  scan.exe -h");
    println!("  scan.exe --help");
    println!();
    println!("Options:");
    println!("  -f <target>    File, directory or glob pattern");
    println!("  -t <threads>   Number of threads (default: 1)");
    println!("  -h, --help    Show this help message");
    println!();
    println!("Examples:");
    println!("  scan.exe file.exe");
    println!("  scan.exe C:\\MyFolder 4");
    println!("  scan.exe -f \"C:\\MyFolder\\*.exe\" -t 4");
    println!("  scan.exe -f \"C:\\MyFolder\\**\\*.exe\" -t 8");
    println!();
    println!("Exit codes:");
    println!("  0    Scan completed successfully");
    println!("  1    Invalid arguments or scan initialization error");
    println!("  2    Partial scan (some files could not be read)");
}

fn parse_args() -> Result<Option<Args>, String> {
    let argv: Vec<String> = env::args().collect();

    if argv
        .iter()
        .skip(1)
        .any(|arg| arg == "-h" || arg == "--help")
    {
        return Ok(None);
    }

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
                    return Err(String::from("Missing thread count after -t"));
                }

                threads = Some(parse_threads(&argv[i])?);
            }

            value => {
                if value.starts_with('-') {
                    return Err(format!("Unknown option: {}", value));
                }

                if target.is_none() {
                    target = Some(value.to_string());
                } else if threads.is_none() {
                    threads = Some(parse_threads(value)?);
                } else {
                    return Err(String::from("Too many arguments"));
                }
            }
        }

        i += 1;
    }

    let target = match target {
        Some(target) => target,
        None => return Err(String::from("Missing target")),
    };

    let threads = threads.unwrap_or(1);

    Ok(Some(Args { target, threads }))
}

fn read_u32(file: &mut File) -> Result<u32, String> {
    let mut bytes = [0u8; 4];

    match file.read_exact(&mut bytes) {
        Ok(()) => {}
        Err(error) => return Err(error.to_string()),
    }

    Ok(u32::from_le_bytes(bytes))
}

fn read_bool(file: &mut File) -> Result<bool, String> {
    let mut bytes = [0u8; 1];

    match file.read_exact(&mut bytes) {
        Ok(()) => {}
        Err(error) => return Err(error.to_string()),
    }

    match bytes[0] {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(String::from("Invalid boolean value in CVD")),
    }
}

fn remaining_bytes(file: &mut File, file_size: u64) -> Result<u64, String> {
    let position = match file.stream_position() {
        Ok(position) => position,
        Err(error) => return Err(error.to_string()),
    };

    match file_size.checked_sub(position) {
        Some(remaining) => Ok(remaining),
        None => Err(String::from("Invalid CVD file position")),
    }
}

fn read_string(file: &mut File, file_size: u64) -> Result<String, String> {
    let length = read_u32(file)?;

    let remaining = remaining_bytes(file, file_size)?;

    if u64::from(length) > remaining {
        return Err(format!(
            "Invalid string length in CVD: {} bytes requested, {} available",
            length, remaining
        ));
    }

    let length = match usize::try_from(length) {
        Ok(length) => length,
        Err(error) => return Err(error.to_string()),
    };

    let mut bytes = vec![0u8; length];

    match file.read_exact(&mut bytes) {
        Ok(()) => {}
        Err(error) => return Err(error.to_string()),
    }

    match String::from_utf8(bytes) {
        Ok(text) => Ok(text),
        Err(error) => Err(error.to_string()),
    }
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

    Ok(exe_dir.join("signatures.cvd"))
}

fn load_signatures() -> Result<Vec<Signature>, String> {
    let path = find_cvd()?;

    let mut file = match File::open(&path) {
        Ok(file) => file,
        Err(error) => {
            return Err(format!("Cannot open {}: {}", path.display(), error));
        }
    };

    let file_size = match file.metadata() {
        Ok(metadata) => metadata.len(),
        Err(error) => return Err(error.to_string()),
    };

    if file_size > MAX_CVD_SIZE {
        return Err(format!("CVD file is too large: {} bytes", file_size));
    }

    let number_of_signatures = read_u32(&mut file)?;

    if number_of_signatures == 0 {
        return Err(String::from("CVD contains no signatures"));
    }

    let remaining = remaining_bytes(&mut file, file_size)?;

    if u64::from(number_of_signatures) > remaining / 9 {
        return Err(String::from("Invalid signature count in CVD"));
    }

    let mut signatures: Vec<Signature> = Vec::new();

    for _ in 0..number_of_signatures {
        let name = read_string(&mut file, file_size)?;

        if name.trim().is_empty() {
            return Err(String::from("Empty signature name in CVD"));
        }

        let ignore_case = read_bool(&mut file)?;

        let number_of_sigs = read_u32(&mut file)?;

        if number_of_sigs == 0 {
            return Err(format!("Empty signature: {}", name));
        }

        let remaining = remaining_bytes(&mut file, file_size)?;

        if u64::from(number_of_sigs) > remaining / 4 {
            return Err(format!("Invalid pattern count in signature {}", name));
        }

        let mut sigs: Vec<String> = Vec::new();

        for _ in 0..number_of_sigs {
            let pattern = read_string(&mut file, file_size)?;

            if pattern.is_empty() {
                return Err(format!("Empty pattern in signature {}", name));
            }

            sigs.push(pattern);
        }

        signatures.push(Signature {
            name,
            sigs,
            ignore_case,
        });
    }

    if remaining_bytes(&mut file, file_size)? != 0 {
        return Err(String::from("Unexpected extra bytes at the end of CVD"));
    }

    Ok(signatures)
}

fn main() {
    let args = match parse_args() {
        Ok(Some(args)) => args,
        Ok(None) => {
            print_usage();
            return;
        }
        Err(error) => {
            eprintln!("Error: {}", error);
            eprintln!("Run scan.exe --help for usage.");
            std::process::exit(1);
        }
    };

    if DEBUG_ME {
        println!("Args: target={} threads={}", args.target, args.threads);
    }

    println!("Scanning: {}", args.target);
    println!("Threads: {}", args.threads);

    let sigs = match load_signatures() {
        Ok(sigs) => sigs,
        Err(error) => {
            eprintln!("Error: Failed to load signatures: {}", error);
            std::process::exit(1);
        }
    };

    if DEBUG_ME {
        println!("Sigs: {:?}", sigs);
    }

    let files = match find_files(&args.target) {
        Ok(files) => files,
        Err(error) => {
            eprintln!("Error: Failed to find files: {}", error);
            std::process::exit(1);
        }
    };

    println!("Found {} files", files.len());

    if DEBUG_ME {
        for file in &files {
            println!("  - {}", file.display());
        }
    }

    let report = match scan(&files, &sigs, args.threads) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("Error: Scan initialization failed: {}", error);
            std::process::exit(1);
        }
    };

    println!("Found {} detections", report.detections.len());

    for result in &report.detections {
        println!(
            "Detected: {} in {}",
            result.signature,
            result.path.display()
        );
    }

    let scanned_files = report.total_files - report.failed_files.len();

    println!();
    println!("Scan summary:");
    println!("  Total files: {}", report.total_files);
    println!("  Scanned files: {}", scanned_files);
    println!("  Failed files: {}", report.failed_files.len());
    println!("  Detections: {}", report.detections.len());

    if !report.failed_files.is_empty() {
        eprintln!("Files that could not be scanned:");

        for error in &report.failed_files {
            eprintln!("  {}: {}", error.path.display(), error.message);
        }

        println!("Scan status: PARTIAL");
        std::process::exit(2);
    }

    println!("Scan status: COMPLETE");
}
