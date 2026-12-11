use filesentinel::{compare, decode, encode, scan, Scan};
use std::error::Error;
use std::path::Path;
use std::process::ExitCode;
use std::{env, fs};

const USAGE: &str = "\
Usage:
  filesentinel init  <directory> <baseline-file>
  filesentinel check <directory> <baseline-file>

Set FILESENTINEL_KEY to sign the baseline and to verify it on every check.
Keep the baseline outside the monitored directory.

Exit codes: 0 no changes, 1 changes found, 2 error";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["init", directory, baseline] => init(Path::new(directory), Path::new(baseline)),
        ["check", directory, baseline] => check(Path::new(directory), Path::new(baseline)),
        ["-h" | "--help"] => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    result.unwrap_or_else(|error| {
        eprintln!("filesentinel: {error}");
        ExitCode::from(2)
    })
}

fn key() -> Result<Option<String>, Box<dyn Error>> {
    match env::var("FILESENTINEL_KEY") {
        Ok(key) if key.is_empty() => Err("FILESENTINEL_KEY is empty".into()),
        Ok(key) => Ok(Some(key)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn scan_directory(directory: &Path) -> Result<Scan, Box<dyn Error>> {
    if !directory.is_dir() {
        return Err(format!("{} is not a directory", directory.display()).into());
    }
    let result = scan(directory);
    for error in &result.errors {
        eprintln!("UNREADABLE  {error}");
    }
    Ok(result)
}

fn init(directory: &Path, baseline: &Path) -> Result<ExitCode, Box<dyn Error>> {
    let key = key()?;
    let result = scan_directory(directory)?;
    fs::write(baseline, encode(&result.files, key.as_ref().map(|key| key.as_bytes())))?;
    let signed = if key.is_some() { "signed" } else { "unsigned" };
    println!("Recorded {} file(s) in an {signed} baseline", result.files.len());
    Ok(if result.errors.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(2) })
}

fn check(directory: &Path, baseline: &Path) -> Result<ExitCode, Box<dyn Error>> {
    let key = key()?;
    let known = decode(&fs::read_to_string(baseline)?, key.as_ref().map(|key| key.as_bytes()))?;
    let result = scan_directory(directory)?;
    let changes = compare(&known, &result.files);
    for change in &changes {
        println!("{change}");
    }
    println!("{} change(s) in {} file(s)", changes.len(), result.files.len());
    Ok(if !result.errors.is_empty() {
        ExitCode::from(2)
    } else if changes.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}
