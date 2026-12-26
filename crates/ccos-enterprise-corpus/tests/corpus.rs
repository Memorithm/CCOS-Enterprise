//! The corpus as its users see it: what goes in comes out whole, only what was
//! reviewed is served, and nothing readable reaches the disk.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use ccos_enterprise_corpus::{
    Corpus, CorpusError, Cursor, FindRequest, ImportOptions, ImportReport, Input, Review,
    SearchRequest, Selection, Writer,
};
use ccos_enterprise_envelope::local::Keyring;
use ccos_enterprise_envelope::EnvelopeCipher;
use ccos_enterprise_tenancy::TenantId;

static NEXT: AtomicU64 = AtomicU64::new(0);
/// Small enough for every test to use several segments.
const SEGMENT: usize = 64 * 1024;

struct Store {
    directory: PathBuf,
    cipher: Arc<EnvelopeCipher>,
}

fn keyring() -> Keyring {
    Keyring::generate(TenantId::validated("acme").unwrap()).unwrap()
}

fn cipher(keyring: Keyring) -> Arc<EnvelopeCipher> {
    Arc::new(keyring.into_cipher().unwrap())
}

impl Store {
    fn new() -> Self {
        Self::with_cipher(cipher(keyring()))
    }

    fn with_cipher(cipher: Arc<EnvelopeCipher>) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "ccos-corpus-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        let store = Self { directory, cipher };
        Writer::create(&store.root(), &store.cipher).unwrap();
        store
    }

    fn root(&self) -> PathBuf {
        self.directory.join("corpus")
    }

    fn writer(&self) -> Writer {
        let mut writer = Writer::open(&self.root(), Arc::clone(&self.cipher)).unwrap();
        writer.set_segment_bytes(SEGMENT).unwrap();
        writer
    }

    fn corpus(&self) -> Corpus {
        Corpus::open(&self.root(), Arc::clone(&self.cipher)).unwrap()
    }

    fn import(&self, inputs: Vec<Input>, reviewed: bool) -> ImportReport {
        let options = ImportOptions {
            review: reviewed.then(|| review("checked")),
            ..ImportOptions::default()
        };
        self.writer()
            .import(inputs.into_iter(), &options, |_| ())
            .unwrap()
    }

    fn files(&self) -> BTreeSet<PathBuf> {
        fs::read_dir(self.root().join("segments"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect()
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn review(reason: &str) -> Review {
    Review {
        at: 1,
        actor: "alice".into(),
        reason: reason.into(),
    }
}

/// Everything served, read by following the cursor with an awkward step.
fn sweep(corpus: &Corpus, step: usize) -> BTreeMap<String, String> {
    let mut read: BTreeMap<String, String> = BTreeMap::new();
    let mut from = None;
    loop {
        let (excerpts, next) = corpus.sweep(from, step).unwrap();
        for excerpt in excerpts {
            let text = read.entry(excerpt.name.clone()).or_default();
            assert_eq!(text.len() as u64, excerpt.offset, "{}", excerpt.name);
            text.push_str(&excerpt.text);
        }
        if next.is_none() {
            return read;
        }
        assert!(next > from, "a sweep must advance");
        from = next;
    }
}

fn search(corpus: &Corpus, query: &str) -> Vec<String> {
    corpus
        .search(SearchRequest::new(query, 10))
        .unwrap()
        .into_iter()
        .map(|hit| hit.name)
        .collect()
}

fn find(text: &str) -> FindRequest<'_> {
    FindRequest {
        text,
        ignore_case: false,
        limit: 5,
        context: 20,
        from: None,
    }
}

/// Deterministic pseudo-random text with a few scripts and structures.
fn prose(seed: u64, bytes: usize) -> String {
    const WORDS: [&str; 20] = [
        "contract",
        "délai",
        "invoice",
        "東京",
        "refund",
        "l'été",
        "clause",
        "server",
        "naïve",
        "warranty",
        "getUserName",
        "Ωmega",
        "article",
        "42",
        "payment",
        "жизнь",
        "supplier",
        "annexe",
        "deadline",
        "café",
    ];
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut text = format!("# Report {seed}\n\n");
    while text.len() < bytes {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        text.push_str(WORDS[(state % 20) as usize]);
        text.push_str(match state >> 32 & 31 {
            0 => ".\n\n",
            1 => "\n## Section\n",
            2..=4 => ". ",
            _ => " ",
        });
    }
    text
}

#[test]
fn sources_of_any_size_are_searched_read_and_swept_without_loss() {
    let store = Store::new();
    let mut expected = BTreeMap::new();
    let mut inputs = Vec::new();
    // The largest spans several segments and comes from a file.
    for (number, bytes) in [300, 5_000, 40_000, 63_000, 700, 300_000, 1, 20_000]
        .into_iter()
        .enumerate()
    {
        let name = format!("docs/{number}.md");
        let mut text = prose(number as u64 + 1, bytes);
        if number == 5 {
            text.push_str("\nThe warehouse code is ZX-81-Q.\n");
            let path = store.directory.join("large.md");
            fs::write(&path, &text).unwrap();
            inputs.push(Input::file(&name, path));
        } else {
            inputs.push(Input::text(&name, &text));
        }
        expected.insert(name, text);
    }
    let report = store.import(inputs, true);
    assert_eq!((report.added, report.skipped), (8, 0));

    let corpus = store.corpus();
    for step in [7, 4096, 1 << 20] {
        assert_eq!(sweep(&corpus, step), expected);
    }
    let status = corpus.status().unwrap();
    assert_eq!(status.sources, 8);
    assert_eq!(
        status.bytes,
        expected.values().map(|t| t.len() as u64).sum::<u64>()
    );
    assert!(status.segments > 4);

    let hits = corpus
        .search(SearchRequest::new("what is the warehouse code?", 3))
        .unwrap();
    assert_eq!(hits[0].name, "docs/5.md");
    assert!(hits[0].text.contains("ZX-81-Q"));
    // The position given by a search reads the same text back.
    let from = Cursor {
        source: hits[0].source,
        offset: hits[0].offset,
    };
    let read = corpus.read(from, hits[0].text.len()).unwrap().unwrap();
    assert_eq!(read.text, hits[0].text);
    assert_eq!(read.total, hits[0].total);

    let found = corpus.find(find("ZX-81-Q")).unwrap();
    assert_eq!((found.total, found.sources), (1, 1));
    let place = &found.occurrences[0];
    let text = &expected["docs/5.md"];
    assert!(text[place.offset as usize..].starts_with("ZX-81-Q"));
    assert!(place.text.contains("warehouse code is ZX-81-Q"));
    corpus.verify().unwrap();
}

#[test]
fn every_occurrence_is_counted_and_reachable() {
    let store = Store::new();
    let texts: Vec<String> = (0..6).map(|seed| prose(seed + 50, 50_000)).collect();
    let inputs = texts
        .iter()
        .enumerate()
        .map(|(n, text)| Input::text(format!("{n}.md"), text))
        .collect();
    store.import(inputs, true);
    let corpus = store.corpus();
    for (needle, ignore_case) in [
        ("refund", false),
        ("東京", false),
        ("DÉLAI", true),
        ("ωMEGA", true),
        ("payment invoice", false),
        ("absent-word", false),
    ] {
        let normal = |text: &str| {
            let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
            if ignore_case {
                text.to_lowercase()
            } else {
                text
            }
        };
        let expected: usize = texts
            .iter()
            .map(|text| normal(text).matches(&normal(needle)).count())
            .sum();
        let mut request = FindRequest {
            ignore_case,
            limit: 50,
            ..find(needle)
        };
        let mut places = Vec::new();
        loop {
            let page = corpus.find(request).unwrap();
            assert_eq!(page.total, expected as u64, "{needle}");
            places.extend(page.occurrences);
            if page.next.is_none() {
                break;
            }
            request.from = page.next;
        }
        assert_eq!(places.len(), expected, "{needle}");
        assert!(places
            .iter()
            .all(|place| normal(&place.text).contains(&normal(needle))));
        let distinct: BTreeSet<_> = places.iter().map(|p| (p.source, p.offset)).collect();
        assert_eq!(distinct.len(), expected, "{needle}");
    }
    assert!(corpus.find(find("  ")).is_err());
}

/// One line without any place to cut it: parts end in the middle of words.
#[test]
fn occurrences_cut_by_the_storage_are_counted_and_shown() {
    for (text, needle) in [
        ("needle".repeat(40_000), "needle"),
        ("abc".repeat(80_000), "abcab"),
        ("a".repeat(200_003), "aaaaaaa"),
        ("délai\u{a0} de ".repeat(20_000), "délai de"),
    ] {
        let store = Store::new();
        store.import(vec![Input::text("line.txt", &text)], true);
        let corpus = store.corpus();
        let normal = text.split_whitespace().collect::<Vec<_>>().join(" ");
        let expected = normal.matches(needle).count() as u64;
        for ignore_case in [false, true] {
            let mut request = FindRequest {
                ignore_case,
                limit: 7_000,
                ..find(needle)
            };
            let mut places = Vec::new();
            loop {
                let page = corpus.find(request).unwrap();
                assert_eq!((page.total, page.sources), (expected, 1), "{needle}");
                places.extend(page.occurrences);
                if page.next.is_none() {
                    break;
                }
                request.from = page.next;
            }
            assert_eq!(places.len() as u64, expected, "{needle}");
            for place in places {
                let shown = place.text.split_whitespace().collect::<Vec<_>>().join(" ");
                assert!(shown.contains(needle), "{needle} at {}", place.offset);
            }
        }
    }
}

#[test]
fn only_reviewed_sources_are_served_and_versions_replace_each_other() {
    let store = Store::new();
    let text = |days: &str| format!("Refunds are accepted within {days} days.\n");
    store.import(vec![Input::text("refunds.md", text("thirty"))], false);
    let corpus = store.corpus();
    assert!(search(&corpus, "refunds").is_empty());
    assert!(sweep(&corpus, 100).is_empty());
    assert_eq!(corpus.find(find("Refunds")).unwrap().total, 0);
    let waiting = corpus.sources(None, true, 0, 10).unwrap().sources;
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].review, None);
    let from = Cursor {
        source: waiting[0].source,
        offset: 0,
    };
    assert_eq!(corpus.read(from, 100).unwrap(), None);
    assert!(corpus.read_for_review(from, 100).unwrap().is_some());

    // Importing again with a review accepts what is already there.
    let report = store.import(vec![Input::text("refunds.md", text("thirty"))], true);
    assert_eq!((report.added, report.unchanged, report.reviewed), (0, 1, 1));
    assert_eq!(search(&corpus, "refunds"), ["refunds.md"]);
    let served = corpus.sources(None, false, 0, 10).unwrap().sources;
    assert_eq!(served[0].review, Some(review("checked")));

    // A new version waits; the reviewed one stays until then.
    let report = store.import(vec![Input::text("refunds.md", text("sixty"))], false);
    assert_eq!((report.added, report.replaced), (1, 0));
    assert!(sweep(&corpus, 100)["refunds.md"].contains("thirty"));
    let report = store.import(vec![Input::text("refunds.md", text("ninety"))], false);
    assert_eq!((report.added, report.replaced), (1, 1));
    let change = store
        .writer()
        .review(Selection::All, review("new policy"))
        .unwrap();
    assert_eq!((change.sources, change.replaced), (1, 1));
    assert_eq!(sweep(&corpus, 100)["refunds.md"], text("ninety"));
    assert_eq!(corpus.sources(None, true, 0, 10).unwrap().sources.len(), 1);
    assert_eq!(corpus.status().unwrap().pending_sources, 0);

    let refused = store.writer().review(Selection::All, review(" "));
    assert!(matches!(refused, Err(CorpusError::Invalid(_))));
}

#[test]
fn a_purge_erases_its_sources_and_leaves_the_others() {
    let store = Store::new();
    let inputs = (0..30)
        .map(|n| Input::text(format!("{n}.md"), prose(n, 9_000)))
        .collect();
    store.import(inputs, true);
    let corpus = store.corpus();
    let before = sweep(&corpus, 5000);
    let files = store.files();
    let chosen: BTreeSet<u64> = corpus
        .sources(Some("7.MD"), false, 0, 100)
        .unwrap()
        .sources
        .iter()
        .map(|source| source.source)
        .collect();
    assert_eq!(chosen.len(), 3);
    let change = store.writer().purge(&chosen).unwrap();
    assert_eq!(change.sources, 3);
    let mut expected = before;
    expected.retain(|name, _| !name.ends_with("7.md"));
    assert_eq!(sweep(&corpus, 5000), expected);
    assert_eq!(corpus.status().unwrap().obsolete_bytes, 0);
    // The files that held them are gone, not merely ignored.
    assert!(files.difference(&store.files()).count() >= 1);
    assert_eq!(store.writer().purge(&chosen).unwrap().sources, 0);
}

#[test]
fn many_small_imports_stay_compact_and_a_reader_follows_them() {
    let store = Store::new();
    let corpus = store.corpus();
    let mut expected = BTreeMap::new();
    for n in 0..40u64 {
        let (name, text) = (format!("note-{n}.txt"), prose(n, 2_000));
        store.import(vec![Input::text(&name, &text)], true);
        expected.insert(name, text);
        // The reader opened before every import sees each of them.
        assert_eq!(corpus.status().unwrap().sources, n + 1);
        // Sources are numbered from 1, in the order of the imports.
        let wanted = format!("Report {n}\n");
        let found = corpus.find(find(&wanted)).unwrap();
        assert_eq!(found.occurrences[0].source, n + 1);
    }
    assert_eq!(sweep(&corpus, 3000), expected);
    assert!(corpus.status().unwrap().segments < 12);
}

#[test]
fn random_histories_match_a_simple_model() {
    for seed in 1..=6u64 {
        let store = Store::new();
        let corpus = store.corpus();
        // name -> (served text, waiting text)
        let mut model: BTreeMap<String, (Option<String>, Option<String>)> = BTreeMap::new();
        let mut state = seed;
        let mut random = move |below: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            (state >> 33) % below
        };
        for step in 0..25u64 {
            match random(4) {
                0 | 1 => {
                    let reviewed = random(2) == 0;
                    let mut inputs = Vec::new();
                    for _ in 0..=random(12) {
                        let name = format!("{}.md", random(15));
                        let bytes = 100 + random(40_000) as usize;
                        let text = prose(random(4) + 1 + step * 10, bytes);
                        inputs.push(Input::text(&name, &text));
                        let entry = model.entry(name).or_default();
                        if reviewed {
                            *entry = (Some(text), None);
                        } else {
                            entry.1 = Some(text);
                        }
                    }
                    store.import(inputs, reviewed);
                }
                2 => {
                    store
                        .writer()
                        .review(Selection::All, review("all"))
                        .unwrap();
                    for entry in model.values_mut() {
                        if let Some(text) = entry.1.take() {
                            entry.0 = Some(text);
                        }
                    }
                }
                _ => {
                    let sources = corpus.sources(None, true, 0, 1000).unwrap().sources;
                    let mut chosen = BTreeSet::new();
                    for source in sources {
                        if random(5) != 0 {
                            continue;
                        }
                        chosen.insert(source.source);
                        let entry = model.get_mut(&source.name).unwrap();
                        if source.review.is_some() {
                            entry.0 = None;
                        } else {
                            entry.1 = None;
                        }
                    }
                    store.writer().purge(&chosen).unwrap();
                }
            }
            let served: BTreeMap<String, String> = model
                .iter()
                .filter_map(|(name, (text, _))| Some((name.clone(), text.clone()?)))
                .collect();
            assert_eq!(sweep(&corpus, 10_000), served, "seed {seed}, step {step}");
            let waiting = model.values().filter(|(_, text)| text.is_some()).count();
            let status = corpus.status().unwrap();
            assert_eq!(status.pending_sources, waiting as u64);
            assert_eq!(status.sources, served.len() as u64);
        }
        corpus.verify().unwrap();
    }
}

#[test]
fn nothing_readable_reaches_the_disk() {
    let store = Store::new();
    let options = ImportOptions {
        review: Some(Review {
            at: 1,
            actor: "canary-actor".into(),
            reason: "canary-reason".into(),
        }),
        ..ImportOptions::default()
    };
    let text = format!("canary-text canaryword\n{}", prose(3, 100_000));
    let mut writer = store.writer();
    writer
        .import(
            [Input::text("canary-name.md", text)].into_iter(),
            &options,
            |_| (),
        )
        .unwrap();
    assert_eq!(search(writer.corpus(), "canaryword")[0], "canary-name.md");
    let mut files: Vec<PathBuf> = store.files().into_iter().collect();
    files.extend(
        ["manifest.sealed", "manifest-copy.sealed", "writer.lock"].map(|f| store.root().join(f)),
    );
    assert!(files.len() > 4);
    for path in files {
        let content = fs::read(&path).unwrap();
        assert!(
            !content.windows(6).any(|window| window == b"canary"),
            "{}",
            path.display()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "{}", path.display());
        }
    }
}

fn damage(path: &Path) {
    let mut bytes = fs::read(path).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    fs::write(path, bytes).unwrap();
}

#[test]
fn verification_reads_the_segment_again_even_after_a_cached_search() {
    let store = Store::new();
    store.import(vec![Input::text("a.md", "Where is the lighthouse?")], true);
    let corpus = store.corpus();
    let hits = corpus.search(SearchRequest::new("lighthouse", 1)).unwrap();
    assert_eq!(hits[0].name, "a.md");
    corpus.verify().unwrap();

    // Keep this reader and its warm page cache alive across the change.
    let files = store.files();
    assert_eq!(files.len(), 1);
    damage(files.first().unwrap());
    assert!(matches!(corpus.verify(), Err(CorpusError::Damaged(_))));
}

#[test]
fn damage_is_detected_and_a_lost_manifest_is_replaced_by_its_copy() {
    let store = Store::new();
    store.import(vec![Input::text("a.md", prose(1, 30_000))], true);
    let expected = sweep(&store.corpus(), 1000);

    damage(&store.root().join("manifest.sealed"));
    let corpus = store.corpus();
    assert!(corpus.status().unwrap().from_copy);
    assert_eq!(sweep(&corpus, 1000), expected);
    // The next writer restores it.
    drop(store.writer());
    assert!(!corpus.status().unwrap().from_copy);

    for name in ["manifest.sealed", "manifest-copy.sealed"] {
        damage(&store.root().join(name));
    }
    let refused = Corpus::open(&store.root(), Arc::clone(&store.cipher));
    assert!(refused.is_err());

    let store = Store::new();
    store.import(vec![Input::text("a.md", prose(1, 30_000))], true);
    damage(store.files().first().unwrap());
    let refused = store.corpus().verify();
    assert!(matches!(refused, Err(CorpusError::Damaged(_))));
}

#[test]
fn leftovers_of_an_interruption_disappear_and_strangers_stay() {
    let store = Store::new();
    store.import(vec![Input::text("a.md", prose(1, 3_000))], true);
    let segments = store.root().join("segments");
    let orphan = segments.join(format!("{}.ccs", "ab".repeat(16)));
    fs::write(&orphan, b"partial").unwrap();
    fs::write(segments.join("notes.txt"), b"not ours").unwrap();
    fs::write(store.root().join("manifest.new"), b"partial").unwrap();
    let mut writer = store.writer();
    assert!(!orphan.exists());
    assert!(segments.join("notes.txt").exists());
    let busy = Writer::open(&store.root(), Arc::clone(&store.cipher));
    assert!(matches!(busy, Err(CorpusError::Busy)));
    writer
        .import(
            [Input::text("b.md", "second")].into_iter(),
            &ImportOptions::default(),
            |_| (),
        )
        .unwrap();
    assert!(!store.root().join("manifest.new").exists());
}

#[test]
fn a_commit_published_by_half_keeps_its_files() {
    let store = Store::new();
    store.import(vec![Input::text("a.md", "first")], true);
    let copy = store.root().join("manifest-copy.sealed");
    let previous = fs::read(&copy).unwrap();
    let mut writer = store.writer();
    // The manifest is replaced, then its copy cannot be.
    fs::remove_file(&copy).unwrap();
    fs::create_dir_all(copy.join("in-the-way")).unwrap();
    let import = |writer: &mut Writer, name: &str| {
        let options = ImportOptions {
            review: Some(review("ok")),
            ..ImportOptions::default()
        };
        writer.import([Input::text(name, name)].into_iter(), &options, |_| ())
    };
    assert!(import(&mut writer, "b.md").is_err());
    store.corpus().verify().unwrap();
    assert_eq!(sweep(&store.corpus(), 1000).len(), 2);
    drop(writer);

    fs::remove_dir_all(&copy).unwrap();
    fs::write(&copy, previous).unwrap();
    let mut writer = store.writer();
    assert_eq!(
        fs::read(&copy).unwrap(),
        fs::read(store.root().join("manifest.sealed")).unwrap()
    );
    import(&mut writer, "c.md").unwrap();
    store.corpus().verify().unwrap();
    assert_eq!(sweep(&store.corpus(), 1000).len(), 3);
}

#[test]
fn a_new_key_takes_over_and_the_old_one_stops_working() {
    let first = keyring();
    let stored = first.encode().unwrap();
    let store = Store::with_cipher(cipher(first));
    store.import(vec![Input::text("a.md", "Some text.")], true);
    assert!(!store.writer().rewrap().unwrap());

    let mut both = Keyring::decode(&stored).unwrap();
    both.rotate().unwrap();
    let mut only_new = Keyring::decode(&both.encode().unwrap()).unwrap();
    assert_eq!(only_new.forget_retired(), 1);
    let (both, only_new) = (cipher(both), cipher(only_new));
    assert!(Corpus::open(&store.root(), Arc::clone(&only_new)).is_err());
    let mut writer = Writer::open(&store.root(), both).unwrap();
    assert!(writer.rewrap().unwrap());
    drop(writer);
    let corpus = Corpus::open(&store.root(), only_new).unwrap();
    assert_eq!(sweep(&corpus, 100)["a.md"], "Some text.");
    assert!(Corpus::open(&store.root(), Arc::clone(&store.cipher)).is_err());
}

#[test]
fn unusable_inputs_are_reported_and_limits_hold() {
    let store = Store::new();
    let file = |name: &str, bytes: &[u8]| {
        let path = store.directory.join(name);
        fs::write(&path, bytes).unwrap();
        Input::file(name, path)
    };
    let report = store.import(
        vec![
            file("binary.txt", b"\x00\x01\x02"),
            file("blank.txt", b" \n"),
            file("latin.txt", b"d\xe9j\xe0 vu"),
            Input::file("missing.txt", store.directory.join("missing.txt")),
            Input::file("folder", &store.directory),
            Input::text("bad\nname", "text"),
            Input::refused("page.pdf", "convert it to text first"),
        ],
        true,
    );
    assert_eq!((report.added, report.skipped), (1, 6));
    assert!(report
        .skipped_inputs
        .contains(&("page.pdf".into(), "convert it to text first".into())));
    assert_eq!(sweep(&store.corpus(), 100)["latin.txt"], "déjà vu");

    let options = ImportOptions {
        max_bytes: Some(1000),
        ..ImportOptions::default()
    };
    let inputs = [("one", 600), ("two", 600)].map(|(n, b)| Input::text(n, prose(1, b)));
    let refused = store.writer().import(inputs.into_iter(), &options, |_| ());
    assert!(matches!(refused, Err(CorpusError::Invalid(_))));
    // The corpus is as usable as before.
    drop(store.writer());
    store.corpus().verify().unwrap();
}

#[test]
fn searches_can_be_restricted_and_repeat_boilerplate_once() {
    let store = Store::new();
    let notice = "Standard warranty notice for every product.";
    let mut inputs: Vec<Input> = (0..5)
        .map(|n| Input::text(format!("products/{n}.md"), notice))
        .collect();
    inputs.push(Input::text(
        "legal/warranty.md",
        "# Warranty\n\nThe warranty lasts two years.",
    ));
    store.import(inputs, true);
    let corpus = store.corpus();
    assert_eq!(search(&corpus, "warranty").len(), 2);
    let request = SearchRequest {
        name_contains: Some("LEGAL/"),
        ..SearchRequest::new("warranty", 10)
    };
    let hits = corpus.search(request).unwrap();
    assert_eq!(hits.len(), 1);
    let request = SearchRequest {
        source: Some(hits[0].source),
        ..SearchRequest::new("warranty product", 10)
    };
    assert_eq!(corpus.search(request).unwrap().len(), 1);
    assert!(search(&corpus, "?!").is_empty());
    assert!(search(&corpus, "unknownword").is_empty());
}
