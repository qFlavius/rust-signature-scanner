use std::fs;
use std::path::{Path, PathBuf};
use wax::Glob;
use wax::walk::Entry;

fn collect_files(dir: &Path, files: &mut Vec<PathBuf>, recursive: bool) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) => {
            eprintln!("Cannot read {}: {}", dir.display(), error);
            return;
        }
    };

    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                eprintln!("Cannot read directory entry: {}", error);
                continue;
            }
        };

        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(error) => {
                eprintln!("Cannot read file type: {}", error);
                continue;
            }
        };

        let path = entry.path();

        if file_type.is_file() {
            files.push(path);
        } else if file_type.is_dir() && recursive {
            collect_files(&path, files, recursive);
        }
    }
}

pub fn find_files(target: &str) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = Vec::new();
    let path = Path::new(target);

    if path.is_file() {
        files.push(path.to_path_buf());
        return files;
    }

    if path.is_dir() {
        collect_files(path, &mut files, true);
        return files;
    }

    let mut base_dir = PathBuf::new();
    let mut pattern_parts: Vec<String> = Vec::new();
    let mut found_pattern = false;

    for component in path.components() {
        let part = component.as_os_str().to_string_lossy();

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
        eprintln!("Invalid target: {}", target);
        return files;
    }

    if base_dir.as_os_str().is_empty() {
        base_dir.push(".");
    }

    let glob_pattern = pattern_parts.join("/");

    let glob = match Glob::new(&glob_pattern) {
        Ok(glob) => glob,
        Err(error) => {
            eprintln!("Invalid glob pattern: {}", error);
            return files;
        }
    };

    for entry in glob.walk(&base_dir) {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                eprintln!("Cannot read glob entry: {}", error);
                continue;
            }
        };

        if entry.file_type().is_file() {
            files.push(entry.path().to_path_buf());
        }
    }

    files
}
