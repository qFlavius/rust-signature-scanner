use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use aho_corasick::{AhoCorasick, MatchKind};
use rayon::prelude::*;

use crate::signature::Signature;

#[derive(Debug)]
pub struct ScanResult {
    pub path: PathBuf,
    pub signature: String,
}

#[derive(Debug)]
pub struct ScanError {
    pub path: PathBuf,
    pub message: String,
}

#[derive(Debug)]
pub struct ScanReport {
    pub detections: Vec<ScanResult>,
    pub failed_files: Vec<ScanError>,
    pub total_files: usize,
}

struct PatternRequirement {
    id: usize,
    ignore_case: bool,
}

struct CompiledSignatures {
    sensitive: Option<AhoCorasick>,
    insensitive: Option<AhoCorasick>,
    sensitive_count: usize,
    insensitive_count: usize,
    requirements: Vec<Vec<PatternRequirement>>,
}

fn compile_signatures(signatures: &[Signature]) -> Result<CompiledSignatures, String> {
    if signatures.is_empty() {
        return Err(String::from("No signatures loaded"));
    }

    let mut sensitive_patterns: Vec<String> = Vec::new();
    let mut insensitive_patterns: Vec<String> = Vec::new();

    let mut sensitive_lookup: HashMap<String, usize> = HashMap::new();
    let mut insensitive_lookup: HashMap<String, usize> = HashMap::new();

    let mut requirements: Vec<Vec<PatternRequirement>> = Vec::new();

    for signature in signatures {
        if signature.sigs.is_empty() {
            return Err(format!("Empty signature: {}", signature.name));
        }

        let mut signature_requirements = Vec::new();

        for sig in &signature.sigs {
            if sig.is_empty() {
                return Err(format!("Empty pattern in {}", signature.name));
            }

            let key = if signature.ignore_case {
                sig.to_ascii_lowercase()
            } else {
                sig.clone()
            };

            let (patterns, lookup) = if signature.ignore_case {
                (&mut insensitive_patterns, &mut insensitive_lookup)
            } else {
                (&mut sensitive_patterns, &mut sensitive_lookup)
            };

            let id = match lookup.get(&key) {
                Some(id) => *id,
                None => {
                    let id = patterns.len();

                    patterns.push(key.clone());
                    lookup.insert(key, id);

                    id
                }
            };

            signature_requirements.push(PatternRequirement {
                id,
                ignore_case: signature.ignore_case,
            });
        }

        requirements.push(signature_requirements);
    }

    let sensitive = if sensitive_patterns.is_empty() {
        None
    } else {
        let matcher = match AhoCorasick::builder()
            .match_kind(MatchKind::Standard)
            .build(&sensitive_patterns)
        {
            Ok(matcher) => matcher,
            Err(error) => return Err(error.to_string()),
        };

        Some(matcher)
    };

    let insensitive = if insensitive_patterns.is_empty() {
        None
    } else {
        let matcher = match AhoCorasick::builder()
            .match_kind(MatchKind::Standard)
            .ascii_case_insensitive(true)
            .build(&insensitive_patterns)
        {
            Ok(matcher) => matcher,
            Err(error) => return Err(error.to_string()),
        };

        Some(matcher)
    };

    Ok(CompiledSignatures {
        sensitive,
        insensitive,
        sensitive_count: sensitive_patterns.len(),
        insensitive_count: insensitive_patterns.len(),
        requirements,
    })
}

fn find_matches(matcher: &AhoCorasick, data: &[u8], count: usize) -> Vec<bool> {
    let mut found = vec![false; count];
    let mut remaining = count;

    for matched in matcher.find_overlapping_iter(data) {
        let id = matched.pattern().as_usize();

        if !found[id] {
            found[id] = true;
            remaining -= 1;

            if remaining == 0 {
                break;
            }
        }
    }

    found
}

fn scan_file(
    path: &Path,
    signatures: &[Signature],
    compiled: &CompiledSignatures,
) -> Result<Vec<ScanResult>, ScanError> {
    if crate::DEBUG_ME {
        println!(
            "Thread {:?} scanning {}",
            std::thread::current().id(),
            path.display()
        );
    }

    let data = match fs::read(path) {
        Ok(data) => data,
        Err(error) => {
            return Err(ScanError {
                path: path.to_path_buf(),
                message: error.to_string(),
            });
        }
    };

    let sensitive_found = match &compiled.sensitive {
        Some(matcher) => find_matches(matcher, &data, compiled.sensitive_count),
        None => Vec::new(),
    };

    let insensitive_found = match &compiled.insensitive {
        Some(matcher) => find_matches(matcher, &data, compiled.insensitive_count),
        None => Vec::new(),
    };

    let mut results: Vec<ScanResult> = Vec::new();

    for (i, signature) in signatures.iter().enumerate() {
        let mut found_all = true;

        for requirement in &compiled.requirements[i] {
            let found = if requirement.ignore_case {
                insensitive_found[requirement.id]
            } else {
                sensitive_found[requirement.id]
            };

            if !found {
                found_all = false;
                break;
            }
        }

        if found_all {
            results.push(ScanResult {
                path: path.to_path_buf(),
                signature: signature.name.clone(),
            });
        }
    }

    Ok(results)
}

pub fn scan(
    files: &[PathBuf],
    signatures: &[Signature],
    threads: u32,
) -> Result<ScanReport, String> {
    if threads == 0 {
        return Err(String::from("Invalid number of threads"));
    }

    let thread_count = match usize::try_from(threads) {
        Ok(count) => count,
        Err(error) => return Err(error.to_string()),
    };

    let compiled = compile_signatures(signatures)?;

    let pool = match rayon::ThreadPoolBuilder::new()
        .num_threads(thread_count)
        .build()
    {
        Ok(pool) => pool,
        Err(error) => return Err(error.to_string()),
    };

    let file_results: Vec<Result<Vec<ScanResult>, ScanError>> = pool.install(|| {
        files
            .par_iter()
            .map(|path| scan_file(path, signatures, &compiled))
            .collect()
    });

    let mut report = ScanReport {
        detections: Vec::new(),
        failed_files: Vec::new(),
        total_files: files.len(),
    };

    for file_result in file_results {
        match file_result {
            Ok(mut detections) => {
                report.detections.append(&mut detections);
            }
            Err(error) => {
                report.failed_files.push(error);
            }
        }
    }

    Ok(report)
}
