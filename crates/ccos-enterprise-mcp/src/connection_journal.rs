//! Immutable content-addressed relationship journal. Integrity is not
//! authority: the governed owner supplies the exact current trusted head,
//! review and source permissions. No model execution or weight mutation.
use ccos_enterprise_qpages::{
    connections::{Authority, ConnectionIndex, Digest, Prepared, Scope, Snapshot, Version},
    policy::VariantPolicy,
    QPageRegistry,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as HashDigest, Sha256};

pub const MAX_BASE_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_SEGMENT_BYTES: usize = 4096;
pub const MAX_SEGMENTS: u64 = 65_536;
const SCHEMA: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Head {
    pub scope: Scope,
    pub base: Digest,
    pub base_epoch: u64,
    pub epoch: u64,
    pub segments: u64,
    pub tail: Digest,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Segment {
    schema: u32,
    parent: Head,
    version: Version,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Format,
    Digest,
    Limit,
    Stale,
    Scope,
    Withdrawn,
    Missing,
    Replay(ccos_enterprise_qpages::connections::Error),
}
fn hash(bytes: &[u8]) -> Digest {
    Sha256::digest(bytes).into()
}

fn decode<T>(bytes: &[u8], limit: usize) -> Result<T, Error>
where
    T: serde::de::DeserializeOwned + Serialize,
{
    if bytes.is_empty() || bytes.len() > limit {
        return Err(Error::Limit);
    }
    let value = serde_json::from_slice(bytes).map_err(|_| Error::Format)?;
    if serde_json::to_vec(&value).map_err(|_| Error::Format)? != bytes {
        return Err(Error::Format);
    }
    Ok(value)
}
fn next_head(parent: Head, digest: Digest) -> Result<Head, Error> {
    let segments = parent.segments.checked_add(1).ok_or(Error::Limit)?;
    if segments > MAX_SEGMENTS || digest == [0; 32] {
        return Err(Error::Limit);
    }
    Ok(Head {
        epoch: parent.epoch.checked_add(1).ok_or(Error::Limit)?,
        segments,
        tail: digest,
        ..parent
    })
}
fn check_head(h: Head) -> Result<(), Error> {
    if h.base == [0; 32] || h.segments > MAX_SEGMENTS {
        return Err(Error::Limit);
    }
    if h.base_epoch.checked_add(h.segments) != Some(h.epoch)
        || (h.segments == 0) != (h.tail == h.base)
        || h.tail == [0; 32]
    {
        return Err(Error::Stale);
    }
    Ok(())
}
pub fn anchor(bytes: &[u8], expected_scope: Scope) -> Result<Head, Error> {
    let snapshot: Snapshot = decode(bytes, MAX_BASE_BYTES)?;
    if snapshot.scope != expected_scope || snapshot.schema_version != SCHEMA {
        return Err(Error::Scope);
    }
    let digest = hash(bytes);
    Ok(Head {
        scope: snapshot.scope,
        base: digest,
        base_epoch: snapshot.epoch,
        epoch: snapshot.epoch,
        segments: 0,
        tail: digest,
    })
}

pub struct PreparedAppend {
    pub bytes: Vec<u8>,
    pub next: Head,
}

/// A host must stage against the exact currently selected index, verify the
/// actual body and reviewer, and compare the selected head again at commit.
pub fn encode_append(
    head: Head,
    prepared: &Prepared,
    authority: &Authority<'_>,
) -> Result<PreparedAppend, Error> {
    check_head(head)?;
    if prepared.snapshot().scope != head.scope || authority.scope != head.scope {
        return Err(Error::Scope);
    }
    if prepared.expected_epoch() != head.epoch
        || head.epoch.checked_add(1) != Some(prepared.snapshot().epoch)
    {
        return Err(Error::Stale);
    }
    if !authority.proofs.contains(&prepared.version().proof) {
        return Err(Error::Withdrawn);
    }
    let bytes = serde_json::to_vec(&Segment {
        schema: SCHEMA,
        parent: head,
        version: prepared.version(),
    })
    .map_err(|_| Error::Format)?;
    if bytes.len() > MAX_SEGMENT_BYTES {
        return Err(Error::Limit);
    }
    let next = next_head(head, hash(&bytes))?;
    Ok(PreparedAppend { bytes, next })
}

/// Verify each immutable link backwards from a trusted head, then recover
/// adjacency once in publication order. Current evidence is still checked
/// by the policy-controlled planner on every access.
pub fn recover(
    registry: &QPageRegistry,
    policy: &VariantPolicy,
    expected: Head,
    base_bytes: &[u8],
    mut read_segment: impl FnMut(Digest) -> Result<Vec<u8>, Error>,
) -> Result<ConnectionIndex, Error> {
    check_head(expected)?;
    if base_bytes.len() > MAX_BASE_BYTES || hash(base_bytes) != expected.base {
        return Err(Error::Digest);
    }
    let base: Snapshot = decode(base_bytes, MAX_BASE_BYTES)?;
    if base.scope != expected.scope
        || base.epoch != expected.base_epoch
        || base.schema_version != SCHEMA
    {
        return Err(Error::Scope);
    }
    let mut current = expected;
    let mut versions = Vec::with_capacity(current.segments as usize);
    while current.segments != 0 {
        let bytes = read_segment(current.tail)?;
        if bytes.len() > MAX_SEGMENT_BYTES || hash(&bytes) != current.tail {
            return Err(Error::Digest);
        }
        let segment: Segment = decode(&bytes, MAX_SEGMENT_BYTES)?;
        if segment.schema != SCHEMA
            || segment.parent.scope != current.scope
            || segment.parent.base != current.base
            || segment.parent.base_epoch != current.base_epoch
            || next_head(segment.parent, current.tail)? != current
        {
            return Err(Error::Stale);
        }
        check_head(segment.parent)?;
        current = segment.parent;
        versions.push(segment.version);
    }
    if current.tail != expected.base || current.epoch != base.epoch {
        return Err(Error::Digest);
    }
    versions.reverse();
    ConnectionIndex::from_committed_versions(
        registry,
        policy,
        expected.scope,
        base,
        expected.epoch,
        versions.into_iter(),
    )
    .map_err(Error::Replay)
}
