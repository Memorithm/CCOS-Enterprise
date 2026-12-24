//! The document corpus: import, review, removal and reading by the operator.
//!
//! These commands may run while an MCP client is connected; it sees each change
//! at its next call. A document is served to a model only once an operator has
//! verified it. Every change is recorded in the operator journal before it is
//! made, by numbers and digests rather than by document names.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ccos_enterprise_corpus::{
    Content, Corpus, Cursor, ImportOptions, Input, Review, SearchRequest, Selection, SourceInfo,
};
use serde::Deserialize;
use serde_json::json;

use crate::args::Args;
use crate::home::{hex, now, printable, Home};

const TEXT_EXTENSIONS: &[&str] = &[
    "txt", "md", "markdown", "rst", "adoc", "org", "tex", "csv", "tsv", "json", "xml", "yaml",
    "yml", "html", "htm", "log", "srt", "vtt",
];
const MAX_DEPTH: usize = 64;
/// Text one conversion may produce.
const MAX_CONVERTED: u64 = 256 * 1024 * 1024;
const PAGE: usize = 1000;
const READ_BYTES: usize = 1024 * 1024;

pub fn run(mut raw: Vec<String>) -> Result<(), String> {
    if raw.is_empty() {
        return Err(
            "documents needs an action: import, list, show, search, verify or purge".into(),
        );
    }
    match raw.remove(0).as_str() {
        "import" => import(&Args::parse(
            raw,
            &["home", "reason", "ext", "converter"],
            &["verify", "jsonl"],
        )?),
        "list" => list(&Args::parse(raw, &["home", "name"], &["pending", "json"])?),
        "show" => show(&Args::parse(raw, &["home"], &[])?),
        "search" => search(&Args::parse(raw, &["home", "limit"], &[])?),
        "verify" => verify(&Args::parse(
            raw,
            &["home", "name", "reason"],
            &["all-pending"],
        )?),
        "purge" => purge(&Args::parse(raw, &["home", "name"], &["yes"])?),
        other => Err(format!("unknown documents action {other:?}")),
    }
}

/// How files become text.
struct Formats {
    /// Extensions read as they are.
    text: BTreeSet<String>,
    /// Extension to command; `{}` stands for the file.
    converters: BTreeMap<String, Vec<String>>,
}

impl Formats {
    fn new(args: &Args) -> Result<Self, String> {
        let mut text: BTreeSet<String> = TEXT_EXTENSIONS.iter().map(|e| e.to_string()).collect();
        for extension in args.get("ext").into_iter().flat_map(|list| list.split(',')) {
            text.insert(extension.trim_start_matches('.').to_ascii_lowercase());
        }
        let mut converters = BTreeMap::new();
        for rule in args.all("converter") {
            let (extension, command) = rule
                .split_once('=')
                .ok_or("--converter needs EXTENSION=COMMAND, with {} for the file")?;
            let command: Vec<String> = command.split_whitespace().map(str::to_owned).collect();
            if extension.is_empty() || command.len() < 2 || !command.iter().any(|part| part == "{}")
            {
                return Err("--converter needs EXTENSION=COMMAND, with {} for the file".into());
            }
            converters.insert(extension.to_ascii_lowercase(), command);
        }
        Ok(Self { text, converters })
    }

    fn extension(path: &Path) -> String {
        path.extension()
            .and_then(|extension| extension.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase()
    }

    fn accepts(&self, path: &Path) -> bool {
        let extension = Self::extension(path);
        self.text.contains(&extension) || self.converters.contains_key(&extension)
    }

    fn input(&self, name: String, path: PathBuf) -> Input {
        let Some(command) = self.converters.get(&Self::extension(&path)) else {
            return Input::file(name, path);
        };
        let content = convert(command, &path).map_or_else(Content::Refused, Content::Text);
        Input { name, content }
    }
}

/// Run a converter without a shell and read the text it writes. The result is
/// kept in memory: a temporary file would hold the text in clear.
fn convert(command: &[String], path: &Path) -> Result<String, String> {
    let mut process = Command::new(&command[0]);
    for part in &command[1..] {
        if part == "{}" {
            process.arg(path);
        } else {
            process.arg(part);
        }
    }
    let mut child = process
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| format!("cannot run {}: {error}", command[0]))?;
    let mut bytes = Vec::new();
    let read = match child.stdout.take() {
        Some(output) => output.take(MAX_CONVERTED + 1).read_to_end(&mut bytes),
        None => return Err(format!("{} has no output", command[0])),
    };
    // The pipe is closed: a converter that still writes stops here.
    let status = child.wait().map_err(|error| error.to_string())?;
    read.map_err(|error| format!("cannot read from {}: {error}", command[0]))?;
    if bytes.len() as u64 > MAX_CONVERTED {
        return Err("the converted text is too long".into());
    }
    if !status.success() {
        return Err(format!("{} ended with {status}", command[0]));
    }
    String::from_utf8(bytes).map_err(|_| format!("{} did not write UTF-8 text", command[0]))
}

/// Files named by the operator. Directories contribute the accepted formats.
fn collect(paths: &[String], formats: &Formats) -> Result<BTreeMap<String, PathBuf>, String> {
    let mut files = BTreeMap::new();
    for path in paths {
        let path = Path::new(path);
        let metadata = fs::metadata(path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        let mut found = Vec::new();
        if metadata.is_dir() {
            walk(path, path, 0, formats, &mut found)?;
        } else {
            found.push((name_of(path.file_name().map(Path::new), path)?, path.into()));
        }
        for (name, file) in found {
            if let Some(first) = files.insert(name.clone(), file) {
                return Err(format!(
                    "two files would both be stored as {name:?} (one is {}); import a common \
                     parent directory instead",
                    first.display()
                ));
            }
        }
    }
    if files.is_empty() {
        return Err(format!(
            "no document found (directories are searched for .{}; add others with --ext or \
             --converter)",
            formats.text.iter().cloned().collect::<Vec<_>>().join(", .")
        ));
    }
    Ok(files)
}

fn name_of(relative: Option<&Path>, path: &Path) -> Result<String, String> {
    relative
        .and_then(Path::to_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("{} has a name that is not UTF-8", path.display()))
}

fn walk(
    root: &Path,
    directory: &Path,
    depth: usize,
    formats: &Formats,
    found: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err(format!("{} is nested too deeply", directory.display()));
    }
    let failed = |error| format!("cannot read {}: {error}", directory.display());
    for entry in fs::read_dir(directory).map_err(failed)? {
        let entry = entry.map_err(failed)?;
        let path = entry.path();
        let kind = entry.file_type().map_err(failed)?;
        // Hidden entries and links are skipped: neither is an explicit choice.
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        if kind.is_dir() {
            walk(root, &path, depth + 1, formats, found)?;
        } else if kind.is_file() && formats.accepts(&path) {
            found.push((name_of(path.strip_prefix(root).ok(), &path)?, path));
        }
    }
    Ok(())
}

/// Documents of a JSON Lines file, read as the import goes.
fn json_lines(path: &str) -> Result<impl Iterator<Item = Input>, String> {
    #[derive(Deserialize)]
    struct Line {
        name: String,
        text: String,
    }
    let file = File::open(path).map_err(|error| format!("cannot read {path}: {error}"))?;
    let label = path.to_owned();
    Ok(BufReader::new(file)
        .lines()
        .enumerate()
        .filter(|(_, line)| !matches!(line, Ok(line) if line.trim().is_empty()))
        .map(move |(index, line)| {
            let decoded = line
                .map_err(|error| error.to_string())
                .and_then(|line| serde_json::from_str::<Line>(&line).map_err(|e| e.to_string()));
            match decoded {
                Ok(line) => Input::text(line.name, line.text),
                Err(error) => Input::refused(format!("{label}:{}", index + 1), error),
            }
        }))
}

fn review(home: &Home, reason: &str) -> Result<Review, String> {
    Ok(Review {
        at: now()?,
        actor: format!("operator of {}", home.config.org),
        reason: reason.to_owned(),
    })
}

fn import(args: &Args) -> Result<(), String> {
    if args.positional.is_empty() {
        return Err("documents import needs at least one file or directory".into());
    }
    let reason = match (args.has("verify"), args.get("reason")) {
        (true, Some(reason)) => Some(reason),
        (true, None) => return Err("--verify requires --reason TEXT".into()),
        (false, Some(_)) => return Err("--reason is only used with --verify".into()),
        (false, None) => None,
    };
    let formats = Formats::new(args)?;
    // Everything the operator may have mistyped is checked before any change.
    let inputs: Box<dyn Iterator<Item = Input>> = if args.has("jsonl") {
        let files = args
            .positional
            .iter()
            .map(|path| json_lines(path))
            .collect::<Result<Vec<_>, _>>()?;
        Box::new(files.into_iter().flatten())
    } else {
        let files = collect(&args.positional, &formats)?;
        Box::new(
            files
                .into_iter()
                .map(|(name, path)| formats.input(name, path)),
        )
    };

    let home = Home::open(&args.home()?)?;
    let mut writer = home.corpus_writer()?;
    let options = ImportOptions {
        review: reason.map(|reason| review(&home, reason)).transpose()?,
        max_bytes: Some(home.config.max_corpus_bytes),
    };
    home.journal("import", "started", json!({"verified": reason.is_some()}))?;
    let mut progress = std::io::stderr().is_terminal().then(std::io::stderr);
    let report = writer
        .import(inputs, &options, |state| {
            if let Some(terminal) = &mut progress {
                let _ = write!(
                    terminal,
                    "\r{} document(s), {} MB stored",
                    state.report.added,
                    state.report.added_bytes / 1_000_000
                );
            }
        })
        .map_err(|error| {
            format!("{error}. Documents already stored remain; run the same import to continue")
        })?;
    if let Some(mut terminal) = progress {
        let _ = writeln!(terminal);
    }
    let status = writer.corpus().status().map_err(|e| e.to_string())?;
    home.journal(
        "import",
        "completed",
        json!({
            "generation": status.generation, "added": report.added,
            "added_bytes": report.added_bytes, "unchanged": report.unchanged,
            "verified": report.reviewed, "replaced": report.replaced, "skipped": report.skipped
        }),
    )?;
    println!(
        "{} document(s) added ({} bytes), {} unchanged, {} earlier version(s) replaced",
        report.added, report.added_bytes, report.unchanged, report.replaced
    );
    if status.pending_sources > 0 {
        println!(
            "{} document(s) wait for a review and are not served: see `documents list --pending`, \
             then `documents verify`.",
            status.pending_sources
        );
    }
    if report.skipped > 0 {
        for (name, reason) in &report.skipped_inputs {
            eprintln!("skipped {}: {}", printable(name), printable(reason));
        }
        return Err(format!(
            "{} document(s) could not be read; the others are stored",
            report.skipped
        ));
    }
    Ok(())
}

/// Every stored document, or those waiting for a review too, page by page.
fn each_document(
    corpus: &Corpus,
    name_contains: Option<&str>,
    mut visit: impl FnMut(SourceInfo) -> Result<(), String>,
) -> Result<(), String> {
    let mut from = Some(0);
    while let Some(start) = from {
        let page = corpus
            .sources(name_contains, true, start, PAGE)
            .map_err(|error| error.to_string())?;
        page.sources.into_iter().try_for_each(&mut visit)?;
        from = page.next;
    }
    Ok(())
}

/// Documents given by number, or by exact name with `--name`.
fn selected(args: &Args, corpus: &Corpus) -> Result<BTreeSet<u64>, String> {
    let mut wanted = BTreeSet::new();
    for number in &args.positional {
        wanted.insert(document_number(number)?);
    }
    let mut found = BTreeSet::new();
    match (args.get("name"), wanted.is_empty()) {
        (Some(name), true) => each_document(corpus, Some(name), |document| {
            if document.name == name {
                found.insert(document.source);
            }
            Ok(())
        })?,
        (None, false) => {
            for number in wanted {
                let page = corpus
                    .sources(None, true, number, 1)
                    .map_err(|error| error.to_string())?;
                if page.sources.first().map(|document| document.source) != Some(number) {
                    return Err(format!("no stored document has the number {number}"));
                }
                found.insert(number);
            }
        }
        _ => return Err("name documents either by number or with --name NAME".into()),
    }
    if found.is_empty() {
        return Err("no stored document matches".into());
    }
    Ok(found)
}

fn document_number(text: &str) -> Result<u64, String> {
    text.parse()
        .map_err(|_| format!("{text:?} is not a document number; see `documents list`"))
}

fn verify(args: &Args) -> Result<(), String> {
    let reason = args.required("reason")?;
    let home = Home::open(&args.home()?)?;
    let mut writer = home.corpus_writer()?;
    let named;
    let (selection, detail) = if args.has("all-pending") {
        if !args.positional.is_empty() || args.get("name").is_some() {
            return Err("--all-pending cannot be combined with another selection".into());
        }
        (Selection::All, json!("all pending"))
    } else {
        named = selected(args, writer.corpus())?;
        (Selection::Sources(&named), numbers(&named))
    };
    home.journal("verify", "started", json!({ "documents": detail }))?;
    let change = writer
        .review(selection, review(&home, reason)?)
        .map_err(|error| format!("cannot verify: {error}"))?;
    home.journal(
        "verify",
        "completed",
        json!({"verified": change.sources, "replaced": change.replaced}),
    )?;
    println!(
        "{} document(s) verified and served, {} earlier version(s) replaced",
        change.sources, change.replaced
    );
    Ok(())
}

/// Numbers for the journal, bounded so that an entry stays small.
fn numbers(documents: &BTreeSet<u64>) -> serde_json::Value {
    const SHOWN: usize = 1000;
    json!({
        "count": documents.len(),
        "numbers": documents.iter().take(SHOWN).collect::<Vec<_>>()
    })
}

fn purge(args: &Args) -> Result<(), String> {
    if !args.has("yes") {
        return Err("a purge is permanent; repeat the command with --yes".into());
    }
    let home = Home::open(&args.home()?)?;
    let mut writer = home.corpus_writer()?;
    let documents = selected(args, writer.corpus())?;
    home.journal(
        "purge",
        "started",
        json!({ "documents": numbers(&documents) }),
    )?;
    let change = writer
        .purge(&documents)
        .map_err(|error| format!("cannot purge: {error}"))?;
    home.journal("purge", "completed", json!({ "purged": change.sources }))?;
    println!(
        "{} document(s) purged. Existing backups still contain them: make a new one with \
         `backup --keep 1`.",
        change.sources
    );
    Ok(())
}

fn list(args: &Args) -> Result<(), String> {
    args.no_positional()?;
    let home = Home::open(&args.home()?)?;
    let corpus = home.corpus()?;
    let mut output = std::io::BufWriter::new(std::io::stdout().lock());
    let mut shown = 0;
    let written = |error| format!("cannot write the list: {error}");
    each_document(&corpus, args.get("name"), |document| {
        if args.has("pending") && document.review.is_some() {
            return Ok(());
        }
        shown += 1;
        if args.has("json") {
            let line = json!({
                "document": document.source, "name": document.name, "bytes": document.bytes,
                "sha256": hex(&document.sha256), "verified": document.review.is_some(),
                "reason": document.review.map(|review| review.reason)
            });
            return writeln!(output, "{line}").map_err(written);
        }
        let state = match document.review {
            Some(_) => "verified",
            None => "pending",
        };
        writeln!(
            output,
            "{:>8}  {state:<8}  {:>12}  {}",
            document.source,
            document.bytes,
            printable(&document.name)
        )
        .map_err(written)
    })?;
    if !args.has("json") {
        writeln!(output, "{shown} document(s)").map_err(written)?;
    }
    output.flush().map_err(written)
}

fn show(args: &Args) -> Result<(), String> {
    let [number] = args.positional.as_slice() else {
        return Err("documents show needs exactly one document number".into());
    };
    let source = document_number(number)?;
    let home = Home::open(&args.home()?)?;
    let corpus = home.corpus()?;
    let mut output = std::io::BufWriter::new(std::io::stdout().lock());
    let mut offset = 0;
    loop {
        let part = corpus
            .read_for_review(Cursor { source, offset }, READ_BYTES)
            .map_err(|error| error.to_string())?
            .ok_or_else(|| format!("no stored document has the number {source}"))?;
        output
            .write_all(printable(&part.text).as_bytes())
            .map_err(|error| format!("cannot write the document: {error}"))?;
        offset = part.end();
        if offset >= part.total {
            return output
                .flush()
                .map_err(|error| format!("cannot write the document: {error}"));
        }
    }
}

fn search(args: &Args) -> Result<(), String> {
    if args.positional.is_empty() {
        return Err("documents search needs a question or keywords".into());
    }
    let limit = args.number("limit", 5)? as usize;
    let home = Home::open(&args.home()?)?;
    let hits = home
        .corpus()?
        .search(SearchRequest::new(&args.positional.join(" "), limit))
        .map_err(|error| error.to_string())?;
    for hit in &hits {
        println!(
            "{} (document {}, byte {})\n{}\n",
            printable(&hit.name),
            hit.source,
            hit.offset,
            printable(&hit.text)
        );
    }
    println!("{} passage(s)", hits.len());
    Ok(())
}
