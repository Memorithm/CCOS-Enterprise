//! Import a corpus, then measure how often a search returns the passage that
//! holds the answer to a question.
//!
//! ```text
//! retrieval_benchmark DIRECTORY DOCUMENTS.jsonl [QUESTIONS.jsonl]...
//! ```
//!
//! `DIRECTORY` is created and kept; running again only imports what changed.
//! A document line is `{"name", "text"}`. A question line is `{"question",
//! "name", "start", "end", "answers"}`: the document that answers it, the byte
//! range of the paragraph that does, and accepted answers. A returned passage
//! counts when it overlaps that range and contains one of the answers.

use std::error::Error;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ccos_enterprise_corpus::{Corpus, ImportOptions, Input, Review, SearchRequest, Writer};
use ccos_enterprise_envelope::local::Keyring;
use ccos_enterprise_tenancy::TenantId;
use serde::Deserialize;

const DEPTHS: [usize; 5] = [1, 5, 10, 20, 50];

#[derive(Deserialize)]
struct Document {
    name: String,
    text: String,
}

#[derive(Deserialize)]
struct Question {
    question: String,
    name: String,
    start: u64,
    end: u64,
    answers: Vec<String>,
}

fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [directory, documents, questions @ ..] = arguments.as_slice() else {
        return Err("usage: retrieval_benchmark DIRECTORY DOCUMENTS [QUESTIONS]...".into());
    };
    let directory = Path::new(directory);
    let (root, key) = (directory.join("corpus"), directory.join("key.json"));
    let fresh = !key.exists();
    if fresh {
        fs::create_dir_all(directory)?;
        let tenant = TenantId::validated("benchmark").ok_or("tenant")?;
        fs::write(&key, &*Keyring::generate(tenant)?.encode()?)?;
    }
    let cipher = Arc::new(Keyring::decode(&fs::read(&key)?)?.into_cipher()?);
    if fresh {
        Writer::create(&root, &cipher)?;
    }

    let started = Instant::now();
    let mut writer = Writer::open(&root, Arc::clone(&cipher))?;
    let inputs = BufReader::new(File::open(documents)?)
        .lines()
        .map_while(Result::ok)
        .map(|line| match serde_json::from_str::<Document>(&line) {
            Ok(document) => Input::text(document.name, document.text),
            Err(error) => Input::refused("line", error.to_string()),
        });
    let options = ImportOptions {
        review: Some(Review {
            at: 0,
            actor: "benchmark".into(),
            reason: "public data".into(),
        }),
        ..ImportOptions::default()
    };
    let report = writer.import(inputs, &options, |_| ())?;
    let elapsed = started.elapsed().as_secs_f64();
    drop(writer);
    let corpus = Corpus::open(&root, cipher)?;
    let status = corpus.status()?;
    println!(
        "import: {} sources, {} skipped, {:.1} MB in {elapsed:.1} s ({:.1} MB/s)",
        report.added,
        report.skipped,
        report.added_bytes as f64 / 1e6,
        report.added_bytes as f64 / 1e6 / elapsed
    );
    println!(
        "corpus: {} sources, {:.1} MB of text, {} passages, {} segments, {:.1} MB on disk",
        status.sources,
        status.bytes as f64 / 1e6,
        status.passages,
        status.segments,
        status.stored_bytes as f64 / 1e6
    );
    for path in questions {
        measure(&corpus, path)?;
    }
    Ok(())
}

fn measure(corpus: &Corpus, path: &str) -> Result<(), Box<dyn Error>> {
    let questions = BufReader::new(File::open(path)?)
        .lines()
        .map(|line| Ok(serde_json::from_str(&line?)?))
        .collect::<Result<Vec<Question>, Box<dyn Error>>>()?;
    let next = AtomicUsize::new(0);
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let results: Vec<(Option<usize>, Duration)> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..threads)
            .map(|_| {
                scope.spawn(|| {
                    let mut results = Vec::new();
                    while let Some(question) = questions.get(next.fetch_add(1, Ordering::Relaxed)) {
                        let started = Instant::now();
                        let hits = corpus
                            .search(SearchRequest::new(&question.question, DEPTHS[4]))
                            .unwrap_or_default();
                        let elapsed = started.elapsed();
                        let rank = hits.iter().position(|hit| {
                            hit.name == question.name
                                && hit.offset < question.end
                                && hit.offset + hit.text.len() as u64 > question.start
                                && question.answers.iter().any(|a| hit.text.contains(a))
                        });
                        results.push((rank, elapsed));
                    }
                    results
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().unwrap_or_default())
            .collect()
    });
    let count = results.len().max(1) as f64;
    print!("{path}: {} questions", results.len());
    for depth in DEPTHS {
        let found = results
            .iter()
            .filter(|(rank, _)| rank.is_some_and(|rank| rank < depth))
            .count();
        print!(
            ", {:.1}% in the first {depth}",
            100.0 * found as f64 / count
        );
    }
    let mut times: Vec<Duration> = results.into_iter().map(|(_, time)| time).collect();
    times.sort_unstable();
    let at = |share: f64| {
        times
            .get((times.len() as f64 * share) as usize)
            .copied()
            .unwrap_or_default()
            .as_secs_f64()
            * 1000.0
    };
    println!(
        "; {threads} at a time, median {:.1} ms, 95th percentile {:.1} ms",
        at(0.5),
        at(0.95)
    );
    Ok(())
}
