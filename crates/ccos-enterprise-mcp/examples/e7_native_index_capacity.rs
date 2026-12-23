//! Native lexical capacity, SML A19 accounting units and synthetic pages.
use ccos_core::doc_memory::{DocRankConfig, DocumentMemory};
use ccos_core::retrieval::{bm25_tokenize, Encoder};
use std::time::Instant;
struct Lexical;
impl Encoder for Lexical {
    fn embedding_dim(&self) -> usize {
        1
    }
    fn encode(&mut self, _: &str) -> Vec<f32> {
        panic!("lexical-only benchmark cannot encode")
    }
}
// Exact SML dialogue.rs accounting heuristic at documented A19 revision,
// not a Transformer tokenizer or proof of the active reader's context.
fn sml_tokens(s: &str) -> usize {
    let (mut n, mut kind, mut len) = (0, 0, 0);
    for c in s.chars() {
        let k = if c.is_alphanumeric() {
            1
        } else if c.is_whitespace() {
            2
        } else {
            3
        };
        if k != kind || len == 8 || k == 3 {
            n += 1;
            len = 0;
        }
        kind = k;
        len += 1;
    }
    n
}
fn page(i: u64) -> String {
    let problem = [
        "vibration",
        "temperature",
        "pressure",
        "leak",
        "wear",
        "alignment",
        "voltage",
        "noise",
    ];
    let parts = [
        "motor", "pump", "bearing", "sensor", "joint", "valve", "relay", "shaft",
    ];
    let (a, b) = (problem[(i % 8) as usize], parts[((i / 8) % 8) as usize]);
    let shift = i % 3 + 1;
    if i % 2 == 0 {
        format!("Dossier cas{i:010} : atelier zone {} poste {shift}. Une anomalie {a} concerne le composant {b}. Le technicien relève un écart après le changement de lot. La coïncidence ne démontre pas la cause. Il consigne le témoin, vérifie la mesure avec un second instrument, isole une hypothèse et compare le résultat avant et après intervention. Le responsable exige un compte rendu, une date de contrôle, le retour arrière et une contre-épreuve indépendante avant validation. AMDEC et PDCA.",i%97)
    } else {
        format!("Case cas{i:010}: line {} shift {shift}. The technician reports {a} on the {b} after a change of batch. The observation alone does not establish a root cause. Isolate a hypothesis and record the control measurement, then compare the outcome with a second calibrated instrument before and after the planned action. The supervisor requests a report, review date, rollback procedure and independent confirmation before closing the case. FMEA and PDCA.",i%97)
    }
}
fn rss() -> (u64, u64) {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let f = |k: &str| {
        s.lines()
            .find(|l| l.starts_with(k))
            .and_then(|l| l.split_ascii_whitespace().nth(1))
            .and_then(|w| w.parse().ok())
            .unwrap_or(0)
    };
    (f("VmRSS:"), f("VmHWM:"))
}
fn main() {
    let mut m = DocumentMemory::new(Lexical, DocRankConfig::default());
    let (mut n, mut tokens, mut words, mut bytes) = (0u64, 0usize, 0usize, 0usize);
    for threshold in [256_000, 1_000_000, 2_000_000, 4_000_000, 8_000_000] {
        let timer = Instant::now();
        while tokens < threshold {
            let p = page(n);
            assert!(p.chars().count() <= 512);
            tokens += sml_tokens(&p);
            words += bm25_tokenize(&p).len();
            bytes += p.len();
            m.upsert(n, &p).unwrap();
            n += 1;
        }
        let ingest = timer.elapsed();
        let timer = Instant::now();
        let first = m.rank(&format!("cas{:010}", n / 2), 16).unwrap();
        assert_eq!(first[0].id, n / 2);
        let first = timer.elapsed();
        let (mut times, mut correct) = (Vec::new(), 0);
        for j in 0..96u64 {
            let i = (j * 7919 + n / 3) % n;
            let q = format!(
                "cas{i:010} {}",
                if i % 2 == 0 {
                    "technicien"
                } else {
                    "technician"
                }
            );
            let now = Instant::now();
            let hits = m.rank(&q, 16).unwrap();
            times.push(now.elapsed().as_micros());
            if hits.first().is_some_and(|h| h.id == i) {
                correct += 1;
            }
        }
        let removed = n / 3;
        assert!(m.delete(removed));
        let q = format!("cas{removed:010}");
        assert!(m.rank(&q, 16).unwrap().is_empty());
        m.upsert(removed, &page(removed)).unwrap();
        assert_eq!(m.rank(&q, 16).unwrap()[0].id, removed);
        times.sort_unstable();
        let p = times[(times.len() * 95).div_ceil(100) - 1];
        let (r, h) = rss();
        println!(
            "{}",
            serde_json::json!({"nominal_sml_accounting_tokens":threshold,"actual_sml_accounting_tokens":tokens,"actual_bm25_words":words,"utf8_bytes":bytes,"pages":n,"ingest_incremental_ms":ingest.as_millis(),"first_query_ms":first.as_millis(),"query_p50_us":times[times.len()/2],"query_p95_us":p,"unique_identity_hits":correct,"queries":96,"rss_kib":r,"hwm_kib":h,"delete_restore_control":true,"scope":"synthetic native lexical component, not served provider or model"})
        );
    }
}
