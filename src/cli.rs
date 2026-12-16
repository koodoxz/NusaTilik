use std::path::PathBuf;

#[derive(Debug)]
pub enum Commands {
    Scan {
        path: PathBuf,
        json: bool,
        strict: bool,
        show_template: bool,
        verify_sha256: Option<String>,
        max_depth: Option<usize>,
    },
    Inspect {
        file: PathBuf,
        json: bool,
    },
    Version,
}

pub fn parse_args<I>(args: I) -> Result<Commands, String>
where
    I: IntoIterator<Item = String>,
{
    let mut it = args.into_iter();
    let _bin = it.next();
    let Some(sub) = it.next() else {
        return Err(usage());
    };
    if sub == "--help" || sub == "-h" {
        return Err(usage());
    }
    if sub == "--version" || sub == "-V" {
        return Ok(Commands::Version);
    }
    match sub.as_str() {
        "scan" => {
            let mut path: Option<PathBuf> = None;
            let mut json = false;
            let mut strict = false;
            let mut show_template = false;
            let mut verify_sha256 = None;
            let mut max_depth = None;
            while let Some(arg) = it.next() {
                match arg.as_str() {
                    "--json" => json = true,
                    "--strict" => strict = true,
                    "--show-template" => show_template = true,
                    "--verify-sha256" => {
                        verify_sha256 = Some(
                            it.next()
                                .ok_or_else(|| "Missing value for --verify-sha256".to_string())?,
                        );
                    }
                    "--max-depth" => {
                        let v = it
                            .next()
                            .ok_or_else(|| "Missing value for --max-depth".to_string())?;
                        max_depth = Some(
                            v.parse::<usize>()
                                .map_err(|_| "Invalid --max-depth integer".to_string())?,
                        );
                    }
                    "--help" | "-h" => return Err(usage()),
                    s if s.starts_with('-') => return Err(format!("Unknown flag: {s}")),
                    s => {
                        if path.is_some() {
                            return Err(format!("Unexpected extra argument: {s}"));
                        }
                        path = Some(PathBuf::from(s));
                    }
                }
            }
            let p = path.ok_or_else(|| "Missing <path> for scan".to_string())?;
            Ok(Commands::Scan {
                path: p,
                json,
                strict,
                show_template,
                verify_sha256,
                max_depth,
            })
        }
        "inspect" => {
            let mut file: Option<PathBuf> = None;
            let mut json = false;
            for arg in it {
                match arg.as_str() {
                    "--json" => json = true,
                    "--help" | "-h" => return Err(usage()),
                    s if s.starts_with('-') => return Err(format!("Unknown flag: {s}")),
                    s => {
                        if file.is_some() {
                            return Err(format!("Unexpected extra argument: {s}"));
                        }
                        file = Some(PathBuf::from(s));
                    }
                }
            }
            let f = file.ok_or_else(|| "Missing <file> for inspect".to_string())?;
            Ok(Commands::Inspect { file: f, json })
        }
        other => Err(format!("Unknown subcommand '{other}'.\n\n{}", usage())),
    }
}

pub fn usage() -> String {
    concat!(
        "NusaTilik v",
        env!("CARGO_PKG_VERSION"),
        " — Pre-Flight Static Security Scanner for Local AI Models\n\n\
USAGE:\n  nusatilik scan <PATH> [--json] [--strict] [--show-template] [--verify-sha256 <HEX>] [--max-depth <N>]\n  nusatilik inspect <FILE> [--json]\n  nusatilik --version\n"
    )
    .to_string()
}
