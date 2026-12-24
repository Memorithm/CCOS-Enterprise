//! `ccos-enterprise` — install and operate one CCOS Enterprise tenant.
//!
//! The governed server (`ccos-enterprise-mcp-server`) is configured entirely by
//! environment variables, expects a pre-provisioned governed store and a signed
//! token that expires within twelve hours, and only accepts calls carrying host
//! metadata that standard MCP clients do not send. This command supplies all of
//! that from one directory, the *home*, so that an operator outside the project
//! can install, use, back up and restore a deployment.
//!
//! Every client call still crosses the server and its admission gates. Changing
//! the documents, approving notes, backups and keys are operator commands: they
//! need the home and its key file, and are never exposed to a model.

#![forbid(unsafe_code)]

mod archive;
mod args;
mod ask;
mod bridge;
mod documents;
mod home;
mod identity;
mod journal;
mod model;
mod notes;
mod operate;

use std::process::ExitCode;

use args::Args;

const USAGE: &str = "\
usage: ccos-enterprise <command> --home DIR [options]

Install
  init            --org ID --tenant ID --actor ID [--key-file FILE]
                  [--token-budget N] [--audience NAME] [--max-corpus-gb N] [--code-memory]
                  create an encrypted deployment in DIR (which must not exist or be
                  empty) and its key file (default: DIR.key.json, beside it)
  client-config   print the MCP client configuration for this deployment
  doctor          check files, permissions, stored data and a real server start

Use
  serve           run the governed MCP server on stdin/stdout for one MCP client
  ask-model       --endpoint URL --model NAME --context-tokens N
                  [--max-output-tokens N] [--api-key-file FILE]
                  choose the OpenAI-compatible model that `ask` uses
  ask             QUESTION [--read-all] [--max-input-tokens N] [--show] [--yes]
                  answer from the documents, with that model; --read-all reads every
                  document in turn; --show prints what would be sent, and stops

Documents
  documents import PATH... [--jsonl] [--ext LIST] [--converter EXT=COMMAND]...
                  [--verify --reason TEXT]
                  store text files; --verify lets a model use them at once.
                  Example: --converter 'pdf=pdftotext {} -'
  documents list  [--pending] [--name TEXT] [--json]
  documents show  NUMBER
  documents search QUESTION [--limit N]
  documents verify (NUMBER... | --name NAME | --all-pending) --reason TEXT
  documents purge  (NUMBER... | --name NAME) --yes

Notes proposed by the connected model (stop `serve` first)
  notes list      [--pending] [--json]
  notes show      ID
  notes verify    (ID... | --all-pending) --reason TEXT
  notes purge     ID... --yes

Maintenance
  backup          --to DIR [--keep N]     add an encrypted, incremental backup
  backup-verify   --from DIR [--number N] check a backup; needs no key
  restore         --from DIR --key-file FILE [--number N]
                  rebuild a deployment in DIR (--home), with a new signing key
  rotate-key      [--forget-old-keys]     replace every key (stop `serve` first);
                  forgetting the old ones makes earlier backups unreadable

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
        "init" => operate::init(&Args::parse(
            raw,
            &[
                "home",
                "org",
                "tenant",
                "actor",
                "key-file",
                "token-budget",
                "audience",
                "max-corpus-gb",
            ],
            &["code-memory"],
        )?),
        "client-config" => operate::client_config(&Args::parse(raw, &["home"], &[])?),
        "doctor" => operate::doctor(&Args::parse(raw, &["home"], &[])?),
        "rotate-key" => operate::rotate_key(&Args::parse(raw, &["home"], &["forget-old-keys"])?),
        "serve" => bridge::serve(&Args::parse(raw, &["home"], &[])?),
        "ask-model" => ask::choose_model(&Args::parse(
            raw,
            &[
                "home",
                "endpoint",
                "model",
                "context-tokens",
                "max-output-tokens",
                "api-key-file",
            ],
            &[],
        )?),
        "ask" => ask::run(&Args::parse(
            raw,
            &["home", "max-input-tokens"],
            &["read-all", "show", "yes"],
        )?),
        "documents" => documents::run(raw),
        "notes" => notes::run(raw),
        "backup" => archive::backup(&Args::parse(raw, &["home", "to", "keep"], &[])?),
        "backup-verify" => archive::verify(&Args::parse(raw, &["from", "number"], &[])?),
        "restore" => archive::restore(&Args::parse(
            raw,
            &["home", "from", "key-file", "number"],
            &[],
        )?),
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
