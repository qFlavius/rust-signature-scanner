use std::env;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

#[path = "src/find.rs"]
mod find;

#[path = "src/signature.rs"]
mod signature;

use find::find_files;
use signature::Signature;

fn parse_signature(path: &Path) -> Result<Signature, String> {
    let content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(error) => return Err(error.to_string()),
    };

    let document = match content.parse::<toml::Table>() {
        Ok(document) => document,
        Err(error) => return Err(error.to_string()),
    };

    let sig = match document.get("Sig") {
        Some(value) => match value.as_table() {
            Some(table) => table,
            None => return Err(String::from("Invalid Sig table")),
        },
        None => return Err(String::from("Missing Sig table")),
    };

    let name = match sig.get("Name") {
        Some(value) => match value.as_str() {
            Some(name) => name,
            None => return Err(String::from("Invalid Name")),
        },
        None => return Err(String::from("Missing Name")),
    };

    if name.trim().is_empty() {
        return Err(String::from("Empty signature name"));
    }

    let patterns = match sig.get("Sigs") {
        Some(value) => match value.as_array() {
            Some(patterns) => patterns,
            None => return Err(String::from("Invalid Sigs")),
        },
        None => return Err(String::from("Missing Sigs")),
    };

    if patterns.is_empty() {
        return Err(String::from("Empty Sigs"));
    }

    let mut sigs: Vec<String> = Vec::new();

    for value in patterns {
        let pattern = match value.as_str() {
            Some(pattern) => pattern,
            None => return Err(String::from("Invalid pattern")),
        };

        if pattern.is_empty() {
            return Err(String::from("Empty pattern"));
        }

        sigs.push(pattern.to_string());
    }

    let ignore_case = match sig.get("ignore_case") {
        Some(value) => match value.as_bool() {
            Some(ignore_case) => ignore_case,
            None => return Err(String::from("Invalid ignore_case")),
        },
        None => return Err(String::from("Missing ignore_case")),
    };

    Ok(Signature {
        name: name.to_string(),
        sigs,
        ignore_case,
    })
}

fn write_string(file: &mut File, value: &str) -> Result<(), String> {
    let bytes = value.as_bytes();

    let length = match u32::try_from(bytes.len()) {
        Ok(length) => length,
        Err(_) => return Err(String::from("String is too long")),
    };

    match file.write_all(&length.to_le_bytes()) {
        Ok(()) => {}
        Err(error) => return Err(error.to_string()),
    }

    match file.write_all(bytes) {
        Ok(()) => {}
        Err(error) => return Err(error.to_string()),
    }

    Ok(())
}

fn build_cvd(input_path: &Path, output_path: &Path) -> Result<(), String> {
    if !input_path.is_dir() {
        return Err(String::from("Invalid signatures directory"));
    }

    let input = match input_path.to_str() {
        Some(input) => input,
        None => return Err(String::from("Invalid directory path")),
    };

    let files = find_files(input);

    for i in &files {
        println!("{}", i.display());
    }

    let mut signatures: Vec<Signature> = Vec::new();

    for path in &files {
        let extension: &OsStr = path.extension().unwrap_or(OsStr::new(""));
        println!("Step 1: {}", extension.to_str().unwrap_or(""));
        if extension.to_str().unwrap_or("") != "toml" {
            continue;
        }
        println!("Step 2: {}", extension.to_str().unwrap_or(""));
        let signature = match parse_signature(path) {
            Ok(signature) => signature,
            Err(error) => {
                return Err(format!("{}: {}", path.display(), error));
            }
        };

        signatures.push(signature);
    }

    if signatures.is_empty() {
        return Err(String::from("No TOML signatures found"));
    }

    let mut file = match File::create(output_path) {
        Ok(file) => file,
        Err(error) => return Err(error.to_string()),
    };

    let count = match u32::try_from(signatures.len()) {
        Ok(count) => count,
        Err(_) => return Err(String::from("Too many signatures")),
    };

    match file.write_all(&count.to_le_bytes()) {
        Ok(()) => {}
        Err(error) => return Err(error.to_string()),
    }

    for signature in &signatures {
        write_string(&mut file, &signature.name)?;

        let ignore_case: u8 = if signature.ignore_case { 1 } else { 0 };

        match file.write_all(&[ignore_case]) {
            Ok(()) => {}
            Err(error) => return Err(error.to_string()),
        }

        let count = match u32::try_from(signature.sigs.len()) {
            Ok(count) => count,
            Err(_) => return Err(String::from("Too many patterns")),
        };

        match file.write_all(&count.to_le_bytes()) {
            Ok(()) => {}
            Err(error) => return Err(error.to_string()),
        }

        for pattern in &signature.sigs {
            write_string(&mut file, pattern)?;
        }
    }

    Ok(())
}

fn main() -> Result<(), String> {
    let input_path = Path::new("signature");

    let out_dir = match env::var("OUT_DIR") {
        Ok(dir) => dir,
        Err(error) => return Err(error.to_string()),
    };

    let mut output_path = PathBuf::from(out_dir);
    output_path.pop();
    output_path.pop();
    output_path.pop();
    let output_path = output_path.join("signatures.cvd");

    build_cvd(input_path, &output_path)?;

    Ok(())
}
