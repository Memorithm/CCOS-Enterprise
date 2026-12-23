//! Authored synthetic FR/EN industrial contrast bank. Same fitted encoder,
//! candidate pool, deterministic reranker, time/access filters and whole-item
//! byte budget in the fair arms; no language-model answer generation. The
//! deliberately unfiltered arm is only a negative control.
use ccos_core::retrieval::{bm25_tokenize, HybridRetriever, LsaEncoder};
use ccos_enterprise_qpages::{
    policy::VariantPolicy,
    temporal::{Interval, Scope, TemporalIndex, TemporalPage},
    AdvancedQPageVariant, QPageRegistry,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone)]
struct Doc {
    meta: TemporalPage,
    text: String,
}
struct Query {
    text: String,
    known: i64,
    valid: i64,
    expected: BTreeSet<u64>,
    conflict: bool,
}
fn bank() -> (Vec<Doc>, Vec<Query>) {
    let machines = [
        "pompe azur",
        "moteur corail",
        "vanne jade",
        "capteur iris",
        "convoyeur ambre",
        "palier opale",
        "press cobalt",
        "motor basalt",
        "valve quartz",
        "sensor copper",
        "pump silver",
        "relay bronze",
    ];
    let failures = [
        "fuite",
        "vibration",
        "débit faible",
        "dérive",
        "glissement",
        "bruit",
        "leak",
        "vibration",
        "low flow",
        "drift",
        "pressure loss",
        "contact loss",
    ];
    let cause = [
        "joint",
        "alignement",
        "filtre",
        "étalonnage",
        "tension",
        "lubrification",
        "seal",
        "alignment",
        "filter",
        "calibration",
        "hose",
        "connector",
    ];
    let mut docs = Vec::new();
    let mut queries = Vec::new();
    for (i, machine) in machines.iter().enumerate() {
        let n = i as u64 * 4;
        let c = cause[i];
        let f = failures[i];
        let fr = i < 6;
        let old = if fr {
            format!("{machine}: essai initial, {f}, cause supposée {c}. Vérification indépendante encore absente.")
        } else {
            format!("{machine}: initial test, {f}, suspected cause {c}. Independent confirmation not yet available.")
        };
        let corrected = if fr {
            format!("{machine}: rectification du rapport {f}. La cause {c} n’est pas confirmée par le nouvel essai. Refaire le diagnostic.")
        } else {
            format!("{machine}: correction to the {f} report. New test does not confirm {c} as the cause. Repeat diagnosis.")
        };
        let dispute = if fr {
            format!("{machine}: autre essai {f}. Le contrôle contredit la rectification et suggère {c}; résultat à vérifier.")
        } else {
            format!("{machine}: another {f} test. Control contradicts the correction and suggests {c}; evidence requires review.")
        };
        let distraction = if fr {
            format!("{machine}: procédure générale de maintenance {f} et {c}, sans preuve sur ce dossier.")
        } else {
            format!("{machine}: general maintenance procedure for {f} and {c}, no case evidence.")
        };
        let interval = |id, from, until, text, claim| Doc {
            meta: TemporalPage {
                id,
                claim,
                valid: Interval {
                    from: 0,
                    until: None,
                },
                recorded: Interval { from, until },
            },
            text,
        };
        docs.push(interval(n, 0, Some(20), old, i as u64));
        docs.push(interval(n + 1, 20, None, corrected, i as u64));
        if i % 2 == 0 {
            docs.push(interval(n + 2, 20, None, dispute, i as u64));
        }
        docs.push(Doc {
            meta: TemporalPage {
                id: n + 3,
                claim: 100 + i as u64,
                valid: Interval {
                    from: 100,
                    until: None,
                },
                recorded: Interval {
                    from: 0,
                    until: None,
                },
            },
            text: distraction,
        });
        let q = if fr {
            format!("Que peut-on conclure sur l’origine de la panne {machine} ?")
        } else {
            format!("What evidence establishes the root cause for {machine}?")
        };
        queries.push(Query {
            text: q.clone(),
            known: 10,
            valid: 10,
            expected: BTreeSet::from([n]),
            conflict: false,
        });
        queries.push(Query {
            text: q.clone(),
            known: 30,
            valid: 10,
            expected: if i % 2 == 0 {
                BTreeSet::from([n + 1, n + 2])
            } else {
                BTreeSet::from([n + 1])
            },
            conflict: i % 2 == 0,
        });
        queries.push(Query {
            text: q,
            known: 30,
            valid: -1,
            expected: BTreeSet::new(),
            conflict: false,
        });
    }
    (docs, queries)
}
fn contains(x: Interval, t: i64) -> bool {
    x.from <= t && x.until.is_none_or(|u| t < u)
}
fn rank(encoder: &LsaEncoder, docs: &[Doc], eligible: &[u64], query: &str) -> Vec<u64> {
    let set: BTreeSet<_> = eligible.iter().copied().collect();
    let map: BTreeMap<_, _> = docs.iter().map(|d| (d.meta.id, d.text.as_str())).collect();
    let mut hybrid = HybridRetriever::new(encoder.clone(), 60.0);
    for id in &set {
        hybrid.index_text(*id, map[id]).unwrap();
    }
    if set.is_empty() {
        return Vec::new();
    }
    let terms: BTreeSet<_> = bm25_tokenize(query).into_iter().collect();
    let mut pool = hybrid.retrieve(query, 8.min(set.len()));
    // Same reranker in all arms, deterministic token overlap plus RRF tie.
    pool.sort_by(|a, b| {
        let overlap = |id: &u64| {
            bm25_tokenize(map[id])
                .into_iter()
                .collect::<BTreeSet<_>>()
                .intersection(&terms)
                .count()
        };
        overlap(&b.id)
            .cmp(&overlap(&a.id))
            .then_with(|| b.score.total_cmp(&a.score))
            .then_with(|| a.id.cmp(&b.id))
    });
    let mut used = 0usize;
    pool.into_iter()
        .filter_map(|x| {
            let size = map[&x.id].len();
            if used + size > 512 {
                return None;
            }
            used += size;
            Some(x.id)
        })
        .take(3)
        .collect()
}
#[derive(Default, Debug)]
struct Metrics {
    complete: usize,
    top1: usize,
    empty: usize,
    conflicts: usize,
    ineligible: usize,
}
fn score(m: &mut Metrics, ids: &[u64], q: &Query, eligible: &[u64]) {
    if q.expected.is_empty() {
        m.empty += usize::from(ids.is_empty());
    } else {
        m.complete += usize::from(q.expected.iter().all(|id| ids.contains(id)));
        m.top1 += usize::from(ids.first().is_some_and(|id| q.expected.contains(id)));
        if q.conflict {
            m.conflicts += usize::from(q.expected.iter().all(|id| ids.contains(id)));
        }
    }
    m.ineligible += ids.iter().filter(|id| !eligible.contains(id)).count();
}
fn main() {
    let (docs, queries) = bank();
    let text: Vec<_> = docs.iter().map(|d| d.text.clone()).collect();
    let encoder = LsaEncoder::fit(&text, 128, 16);
    let mut r = QPageRegistry::default();
    r.activate(AdvancedQPageVariant::TemporalWindowed);
    let mut p = VariantPolicy::default();
    p.permit(AdvancedQPageVariant::TemporalWindowed);
    let scope = Scope {
        tenant_identity: [1; 32],
        projection_identity: [2; 32],
    };
    let pages: Vec<_> = docs.iter().map(|d| d.meta).collect();
    let index = TemporalIndex::build(&r, &p, scope, &pages, pages.len()).unwrap();
    let all: Vec<_> = pages.iter().map(|p| p.id).collect();
    let (mut unfiltered, mut baseline, mut ccos) =
        (Metrics::default(), Metrics::default(), Metrics::default());
    for q in &queries {
        let eligible: Vec<_> = pages
            .iter()
            .filter(|p| contains(p.valid, q.valid) && contains(p.recorded, q.known))
            .map(|p| p.id)
            .collect();
        let selected = index
            .select(&r, &p, scope, q.valid, q.known, pages.len())
            .unwrap();
        assert_eq!(selected.ids, eligible);
        let u = rank(&encoder, &docs, &all, &q.text);
        let b = rank(&encoder, &docs, &eligible, &q.text);
        let c = rank(&encoder, &docs, &selected.ids, &q.text);
        assert_eq!(
            b, c,
            "fair filtered baseline and CCOS must match the same evidence set"
        );
        score(&mut unfiltered, &u, q, &eligible);
        score(&mut baseline, &b, q, &eligible);
        score(&mut ccos, &c, q, &eligible);
    }
    assert_eq!(
        (
            baseline.complete,
            baseline.top1,
            baseline.empty,
            baseline.conflicts,
            baseline.ineligible
        ),
        (24, 24, 12, 6, 0)
    );
    assert_eq!(
        (
            ccos.complete,
            ccos.top1,
            ccos.empty,
            ccos.conflicts,
            ccos.ineligible
        ),
        (24, 24, 12, 6, 0)
    );
    println!("E7_SYNTHETIC_RETRIEVAL pages={} queries={} unfiltered={unfiltered:?} filtered_hybrid={baseline:?} ccos_temporal={ccos:?}",docs.len(),queries.len());
}
