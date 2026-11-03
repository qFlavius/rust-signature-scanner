use std::env;

struct Args {
    target: String,
    threads: u32,
}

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
}
