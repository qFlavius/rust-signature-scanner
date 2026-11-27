use std::fs;
use std::path::{Path, PathBuf};
use wax::Glob;
use wax::walk::Entry;

fn collect_files(dir: &Path, files: &mut Vec<PathBuf>, recursive: bool) -> Result<(), String> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) => {
            return Err(format!(
                "Cannot read directory {}: {}",
                dir.display(),
                error
            ));
        }
    };

    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => return Err(error.to_string()),
        };

        let path = entry.path();

        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(error) => {
                return Err(format!(
                    "Cannot read file type {}: {}",
                    path.display(),
                    error
                ));
            }
        };

        if file_type.is_file() {
            files.push(path);
        } else if file_type.is_dir() && recursive {
            collect_files(&path, files, recursive)?;
        }
    }

    Ok(())
}

pub fn find_files(target: &str) -> Result<Vec<PathBuf>, String> {
    let mut files: Vec<PathBuf> = Vec::new();
    let path = Path::new(target);

    if path.is_file() {
        files.push(path.to_path_buf());
        return Ok(files);
    }

    if path.is_dir() {
        collect_files(path, &mut files, true)?;
        return Ok(files);
    }

    let mut base_dir = PathBuf::new();
    let mut pattern_parts: Vec<String> = Vec::new();
    let mut found_pattern = false;

    for component in path.components() {
        let part = match component.as_os_str().to_str() {
            Some(part) => part,
            None => return Err(String::from("Invalid UTF-8 path")),
        };

        if !found_pattern
            && (part.contains('*')
                || part.contains('?')
                || part.contains('[')
                || part.contains('{')
                || part.contains('$')
                || part.contains('<')
                || part.contains("(?"))
        {
            found_pattern = true;
        }

        if found_pattern {
            pattern_parts.push(part.to_string());
        } else {
            base_dir.push(component.as_os_str());
        }
    }

    if !found_pattern {
        return Err(format!("Invalid or nonexistent target: {}", target));
    }

    if base_dir.as_os_str().is_empty() {
        base_dir.push(".");
    }

    let metadata = match fs::metadata(&base_dir) {
        Ok(metadata) => metadata,
        Err(error) => {
            return Err(format!(
                "Cannot access directory {}: {}",
                base_dir.display(),
                error
            ));
        }
    };

    if !metadata.is_dir() {
        return Err(format!("Not a directory: {}", base_dir.display()));
    }

    let glob_pattern = pattern_parts.join("/");

    let glob = match Glob::new(&glob_pattern) {
        Ok(glob) => glob,
        Err(error) => {
            return Err(format!("Invalid glob pattern {}: {}", glob_pattern, error));
        }
    };

    for entry in glob.walk(&base_dir) {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                return Err(format!("Cannot read glob entry: {}", error));
            }
        };

        if entry.file_type().is_file() {
            files.push(entry.path().to_path_buf());
        }
    }

    Ok(files)
}
