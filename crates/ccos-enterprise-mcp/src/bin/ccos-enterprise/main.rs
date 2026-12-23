//! `ccos-enterprise` — install and operate one CCOS Enterprise tenant.
//!
//! The governed server (`ccos-enterprise-mcp-server`) is configured entirely by
//! environment variables, expects a pre-provisioned governed store and a signed
//! token that expires within twelve hours, and only accepts calls carrying host
//! metadata that standard MCP clients do not send. This command supplies all of
//! that from one directory, the *home*, so that an operator outside the project
//! can install, use, back up and restore a deployment.
//!
//! It adds no authority to the served surface. Every client call still crosses
//! the unmodified server and its admission gates. Trust promotion, purge and
//! backup are offline operator commands: they need filesystem access to the
//! home and its exclusive lock, and are never exposed to a model.

#![forbid(unsafe_code)]

mod archive;
mod args;
mod bridge;
mod documents;
mod home;
mod identity;
mod operate;

use std::process::ExitCode;

use args::Args;

const USAGE: &str = "\
usage: ccos-enterprise <command> --home DIR [options]

Install
  init            --org ID --tenant ID --actor ID [--token-budget N] [--audience NAME]
                  create a new deployment in DIR (DIR must not exist or be empty)
  client-config   print the MCP client configuration for this deployment
  doctor          check files, permissions, stored data and a real server start

Use
  serve           run the governed MCP server on stdin/stdout for one MCP client

Documents (stop `serve` first)
  documents import PATH... [--verify --reason TEXT [--replace]]
                  store UTF-8 text files; --verify makes them recallable;
                  --replace purges what earlier versions of the same files left
  documents list  [--pending] [--json]
  documents show  ID
  documents verify (ID... | --source NAME | --all-pending) --reason TEXT
  documents purge  (ID... | --source NAME) --yes

Maintenance (stop `serve` first)
  backup          --to DIR      write a verified backup (never includes signing keys)
  backup-verify   --from DIR --tenant ID
  restore         --from DIR --tenant ID
                  rebuild a deployment in DIR (--home), with a new signing key
  rotate-key      replace the token signing key

DIR defaults to $CCOS_ENTERPRISE_HOME. Licence: PolyForm Noncommercial 1.0.0;
commercial use requires a separate licence (see LICENSING.md).";

fn run(mut raw: Vec<String>) -> Result<(), String> {
    if raw.is_empty() {
        return Err(USAGE.into());
    }
    let command = raw.remove(0);
    if raw.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("{USAGE}");
        return Ok(());
    }
    match command.as_str() {
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        "version" | "--version" | "-V" => {
            println!("ccos-enterprise {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "init" => {
            let options = Args::parse(
                raw,
                &["home", "org", "tenant", "actor", "token-budget", "audience"],
                &[],
            )?;
            operate::init(&options)
        }
        "client-config" => operate::client_config(&Args::parse(raw, &["home"], &[])?),
        "doctor" => operate::doctor(&Args::parse(raw, &["home"], &[])?),
        "rotate-key" => operate::rotate_key(&Args::parse(raw, &["home"], &[])?),
        "serve" => bridge::serve(&Args::parse(raw, &["home"], &[])?),
        "documents" => documents::run(raw),
        "backup" => archive::backup(&Args::parse(raw, &["home", "to"], &[])?),
        "backup-verify" => archive::verify(&Args::parse(raw, &["from", "tenant"], &[])?),
        "restore" => archive::restore(&Args::parse(raw, &["home", "from", "tenant"], &[])?),
        other => Err(format!("unknown command {other:?}\n\n{USAGE}")),
    }
}

fn main() -> ExitCode {
    let arguments: Result<Vec<String>, _> = std::env::args_os()
        .skip(1)
        .map(std::ffi::OsString::into_string)
        .collect();
    let outcome = arguments
        .map_err(|value| format!("argument is not valid UTF-8: {value:?}"))
        .and_then(run);
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ccos-enterprise: {error}");
            ExitCode::FAILURE
        }
    }
}
