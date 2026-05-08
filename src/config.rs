//! Configuration parsed from CLI flags + environment variables.
//!
//! CLI parsing uses [`getopt_iter`]; env-var fallbacks are resolved via
//! [`std::env::var`]. CLI flags take precedence over env vars; env vars take
//! precedence over the built-in defaults.

use std::env;
use std::ffi::OsString;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Duration;

use getopt_iter::Getopt;

use crate::Error;

/// Resolved configuration for the daemon.
#[derive(Debug, Clone)]
pub struct Config {
    pub netbox_url: String,
    pub netbox_token: String,
    pub bind: SocketAddr,
    pub hostname: String,
    pub cache_ttl: Duration,
    pub idle_timeout: Duration,
    pub max_connections: usize,
    pub log_filter: String,
}

const OPTSTRING: &str = ":h(help)u:(netbox-url)t:(netbox-token)b:(bind)H:(hostname)\
                         c:(cache-ttl)i:(idle-timeout)m:(max-connections)l:(log)";

const USAGE_TEMPLATE: &str = "Usage: {prog} [OPTIONS]

  -u, --netbox-url URL           NetBox base URL          [env NETBOX_URL]
  -t, --netbox-token TOKEN       NetBox API token         [env NETBOX_TOKEN]
  -b, --bind ADDR                Listen address           [env RWHOISD_BIND]            (default 0.0.0.0:4321)
  -H, --hostname HOST            rwhois banner hostname   [env RWHOISD_HOSTNAME]        (default: system hostname)
  -c, --cache-ttl SECONDS        NetBox lookup TTL        [env RWHOISD_CACHE_TTL]       (default 60)
  -i, --idle-timeout SECONDS     Per-session idle timeout [env RWHOISD_IDLE_TIMEOUT]    (default 120)
  -m, --max-connections N        Max concurrent clients   [env RWHOISD_MAX_CONNECTIONS] (default 256)
  -l, --log FILTER               tracing-subscriber env-filter directive
                                                          [env RUST_LOG]                (default info)
  -h, --help                     Print this help and exit
";

fn render_usage(prog: &str) -> String {
    USAGE_TEMPLATE.replace("{prog}", prog)
}

/// Outcome of CLI parsing — separated so `main` can short-circuit on `--help`.
#[allow(dead_code)] // `prog` is exposed for callers that don't go through `from_env_or_exit`.
pub enum CliOutcome {
    /// Successfully parsed configuration plus the program name (basename of
    /// `argv[0]`) for use in diagnostic output.
    Run { prog: String, config: Config },
    /// `--help` / `-h` was passed; caller should print help and exit 0.
    PrintHelp { prog: String },
}

/// Parse `argv` (typically `std::env::args_os()`), then layer env-var
/// fallbacks and defaults on top.
///
/// # Errors
/// Returns a tuple of `(prog_name, Error)` so callers can render diagnostics
/// using the same program name `getopt_iter` extracted from `argv[0]`.
pub fn parse<I, V>(argv: I) -> Result<CliOutcome, (String, Error)>
where
    I: IntoIterator<Item = V>,
    V: getopt_iter::ArgV,
{
    let mut netbox_url: Option<String> = None;
    let mut netbox_token: Option<String> = None;
    let mut bind: Option<String> = None;
    let mut hostname: Option<String> = None;
    let mut cache_ttl: Option<String> = None;
    let mut idle_timeout: Option<String> = None;
    let mut max_connections: Option<String> = None;
    let mut log_filter: Option<String> = None;

    let mut opts = Getopt::new(argv, OPTSTRING);
    let mut help = false;
    let mut early_err: Option<Error> = None;
    for opt in opts.by_ref() {
        let res: crate::Result<()> = (|| {
            match opt.val() {
                'h' => {
                    help = true;
                    Ok(())
                }
                'u' => {
                    netbox_url = take_arg(&opt, "--netbox-url")?;
                    Ok(())
                }
                't' => {
                    netbox_token = take_arg(&opt, "--netbox-token")?;
                    Ok(())
                }
                'b' => {
                    bind = take_arg(&opt, "--bind")?;
                    Ok(())
                }
                'H' => {
                    hostname = take_arg(&opt, "--hostname")?;
                    Ok(())
                }
                'c' => {
                    cache_ttl = take_arg(&opt, "--cache-ttl")?;
                    Ok(())
                }
                'i' => {
                    idle_timeout = take_arg(&opt, "--idle-timeout")?;
                    Ok(())
                }
                'm' => {
                    max_connections = take_arg(&opt, "--max-connections")?;
                    Ok(())
                }
                'l' => {
                    log_filter = take_arg(&opt, "--log")?;
                    Ok(())
                }
                ':' => Err(Error::Config(format!(
                    "missing argument for -{}",
                    opt.erropt().unwrap_or('?')
                ))),
                '?' => Err(Error::Config(format!(
                    "unknown option -{}",
                    opt.erropt().unwrap_or('?')
                ))),
                _ => Ok(()),
            }
        })();
        if let Err(e) = res {
            early_err = Some(e);
            break;
        }
        if help {
            break;
        }
    }

    let prog = opts.prog_name().to_owned();

    if let Some(e) = early_err {
        return Err((prog, e));
    }
    if help {
        return Ok(CliOutcome::PrintHelp { prog });
    }

    let config = match build_config(
        netbox_url,
        netbox_token,
        bind,
        hostname,
        cache_ttl,
        idle_timeout,
        max_connections,
        log_filter,
        opts.remaining(),
    ) {
        Ok(c) => c,
        Err(e) => return Err((prog, e)),
    };
    Ok(CliOutcome::Run { prog, config })
}

#[allow(clippy::too_many_arguments)]
fn build_config<I, V>(
    netbox_url: Option<String>,
    netbox_token: Option<String>,
    bind: Option<String>,
    hostname: Option<String>,
    cache_ttl: Option<String>,
    idle_timeout: Option<String>,
    max_connections: Option<String>,
    log_filter: Option<String>,
    remaining: I,
) -> crate::Result<Config>
where
    I: IntoIterator<Item = V>,
{
    let positional = remaining.into_iter().count();
    if positional > 0 {
        return Err(Error::Config(format!(
            "unexpected positional argument(s): {positional}"
        )));
    }

    let netbox_url = required(netbox_url, "NETBOX_URL", "--netbox-url")?;
    let netbox_token = required(netbox_token, "NETBOX_TOKEN", "--netbox-token")?;

    let bind = bind
        .or_else(|| env::var("RWHOISD_BIND").ok())
        .unwrap_or_else(|| "0.0.0.0:4321".to_owned())
        .parse::<SocketAddr>()
        .map_err(|e| Error::Config(format!("invalid --bind address: {e}")))?;

    let hostname = hostname
        .or_else(|| env::var("RWHOISD_HOSTNAME").ok())
        .unwrap_or_else(|| {
            hostname::get()
                .ok()
                .and_then(|h| h.into_string().ok())
                .unwrap_or_else(|| "localhost".to_owned())
        });

    let cache_ttl = parse_u64(cache_ttl, "RWHOISD_CACHE_TTL", "--cache-ttl", 60)?;
    let idle_timeout = parse_u64(idle_timeout, "RWHOISD_IDLE_TIMEOUT", "--idle-timeout", 120)?;
    let max_connections = usize::try_from(parse_u64(
        max_connections,
        "RWHOISD_MAX_CONNECTIONS",
        "--max-connections",
        256,
    )?)
    .map_err(|e| Error::Config(format!("--max-connections out of range: {e}")))?;

    let log_filter = log_filter
        .or_else(|| env::var("RUST_LOG").ok())
        .unwrap_or_else(|| "info".to_owned());

    Ok(Config {
        netbox_url,
        netbox_token,
        bind,
        hostname,
        cache_ttl: Duration::from_secs(cache_ttl),
        idle_timeout: Duration::from_secs(idle_timeout),
        max_connections,
        log_filter,
    })
}

/// Print the help text to stdout for the given program name.
pub fn print_help(prog: &str) {
    print!("{}", render_usage(prog));
}

/// Convenience: parse from the real process argv. Returns the resolved
/// [`Config`], or an [`ExitCode`] suitable for `process::exit` when help was
/// requested or the args were invalid.
pub fn from_env_or_exit() -> Result<Config, ExitCode> {
    let args: Vec<OsString> = env::args_os().collect();
    match parse(args) {
        Ok(CliOutcome::Run { config, .. }) => Ok(config),
        Ok(CliOutcome::PrintHelp { prog }) => {
            print_help(&prog);
            Err(ExitCode::SUCCESS)
        }
        Err((prog, err)) => {
            eprintln!("{prog}: {err}");
            eprintln!();
            eprint!("{}", render_usage(&prog));
            Err(ExitCode::from(2))
        }
    }
}

fn take_arg(opt: &getopt_iter::Opt, flag: &str) -> crate::Result<Option<String>> {
    let value = opt
        .arg()
        .ok_or_else(|| Error::Config(format!("missing argument for {flag}")))?;
    Ok(Some(value.to_owned()))
}

fn required(value: Option<String>, env_key: &str, flag: &str) -> crate::Result<String> {
    if let Some(v) = value {
        return Ok(v);
    }
    if let Ok(v) = env::var(env_key)
        && !v.is_empty()
    {
        return Ok(v);
    }
    Err(Error::Config(format!(
        "missing required value (set {flag} or ${env_key})"
    )))
}

fn parse_u64(
    cli: Option<String>,
    env_key: &str,
    flag: &str,
    default: u64,
) -> crate::Result<u64> {
    let raw = cli.or_else(|| env::var(env_key).ok());
    match raw {
        None => Ok(default),
        Some(s) => s
            .parse::<u64>()
            .map_err(|e| Error::Config(format!("invalid {flag} ({s:?}): {e}"))),
    }
}
