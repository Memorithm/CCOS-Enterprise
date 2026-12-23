//! Bounded append-only provider storage, selected atomically with governance.
//! A v3 selector binds every immutable delta and the v2 base. The logical full
//! image digest is preserved; storage bytes are not a new model format. This
//! first path is plaintext development only and always falls back to a complete
//! generation on incompatible updates, purge or a bounded chain ceiling.
use super::*;
use ccos_enterprise_memory::MemoryAssetId;
use std::collections::BTreeSet;

const MAX_CHAIN: usize = 32;
pub(super) const MAX_DELTA_BYTES: usize = 2 * 1024 * 1024;
const MAX_APPEND: usize = 256;
const MAX_ROWS: usize = 131_072;
const MAX_VECTORS: usize = 32 * 1024 * 1024;
const MAX_PAYLOADS: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pin {
    generation: u64,
    image_sha256: String,
    governance_sha256: String,
    artifact_sha256: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Chain {
    base: Pin,
    segments: Vec<Pin>,
}
impl Chain {
    pub(super) fn anchor(selector: &WireSelector) -> Self {
        Self {
            base: Pin {
                generation: selector.generation,
                image_sha256: selector.image_sha256.clone(),
                governance_sha256: selector.governance_sha256.clone(),
                artifact_sha256: selector.image_sha256.clone(),
            },
            segments: Vec::new(),
        }
    }
    fn last(&self) -> &Pin {
        self.segments.last().unwrap_or(&self.base)
    }
    fn validate(&self, selector: &WireSelector) -> Result<(), ProviderGenerationError> {
        if self.segments.is_empty()
            || self.segments.len() > MAX_CHAIN
            || self.base.artifact_sha256 != self.base.image_sha256
        {
            return Err(invalid());
        }
        let mut previous = self.base.generation;
        for pin in std::iter::once(&self.base).chain(&self.segments) {
            for d in [
                &pin.image_sha256,
                &pin.governance_sha256,
                &pin.artifact_sha256,
            ] {
                parse_digest(d)?;
            }
        }
        for pin in &self.segments {
            if previous.checked_add(1) != Some(pin.generation) {
                return Err(invalid());
            }
            previous = pin.generation;
        }
        if self.last().generation != selector.generation
            || self.last().image_sha256 != selector.image_sha256
            || self.last().governance_sha256 != selector.governance_sha256
        {
            return Err(invalid());
        }
        Ok(())
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    asset_id: String,
    embedding_bits: Vec<u32>,
    payload: Vec<u8>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Delta {
    version: u32,
    tenant: String,
    config: RecoveryConfig,
    generation: u64,
    parent_image_sha256: String,
    image_sha256: String,
    governance_sha256: String,
    prefix_rows: usize,
    rows: Vec<Row>,
}
pub(super) struct PreparedSegment {
    pub bytes: Vec<u8>,
    pub chain: Chain,
}
fn invalid() -> ProviderGenerationError {
    ProviderGenerationError::Invalid("invalid append-only provider chain")
}
fn bitwise_eq(a: &RecoveryRecord, b: &RecoveryRecord) -> bool {
    a.asset_id == b.asset_id
        && a.payload == b.payload
        && a.forgotten == b.forgotten
        && a.embedding.len() == b.embedding.len()
        && a.embedding
            .iter()
            .zip(&b.embedding)
            .all(|(a, b)| a.to_bits() == b.to_bits())
}
pub(super) fn prepare(
    store: &ProviderGenerationStore,
    config: RecoveryConfig,
    records: &[RecoveryRecord],
    generation: u64,
    governance_bytes: &[u8],
    image: &RecoveryImage,
) -> Result<Option<PreparedSegment>, ProviderGenerationError> {
    if !store.segmented_append || store.cipher.is_some() || config != store.config {
        return Ok(None);
    }
    let Some(mut chain) = store.append_chain.clone() else {
        return Ok(None);
    };
    let prior = store.recovered.source_records();
    if chain.segments.len() == MAX_CHAIN
        || records.len() <= prior.len()
        || records.len() - prior.len() > MAX_APPEND
        || records.iter().any(RecoveryRecord::is_physically_purged)
        || !prior
            .iter()
            .zip(records)
            .all(|(old, new)| bitwise_eq(old, new))
        || records[prior.len()..]
            .iter()
            .any(|r| r.forgotten || r.payload.is_empty())
    {
        return Ok(None);
    }
    if chain.last().generation != store.generation
        || chain.last().image_sha256 != hex_digest(store.recovered.digest())
    {
        return Err(invalid());
    }
    let delta = Delta {
        version: 1,
        tenant: store.tenant.as_str().into(),
        config,
        generation,
        parent_image_sha256: chain.last().image_sha256.clone(),
        image_sha256: hex_digest(image.digest()),
        governance_sha256: sha256_hex(governance_bytes),
        prefix_rows: prior.len(),
        rows: records[prior.len()..]
            .iter()
            .map(|r| Row {
                asset_id: r.asset_id.as_str().into(),
                embedding_bits: r.embedding.iter().map(|v| v.to_bits()).collect(),
                payload: r.payload.clone(),
            })
            .collect(),
    };
    let bytes = serde_json::to_vec(&delta).map_err(ProviderGenerationError::Json)?;
    if bytes.len() > MAX_DELTA_BYTES {
        return Ok(None);
    }
    chain.segments.push(Pin {
        generation,
        image_sha256: delta.image_sha256,
        governance_sha256: delta.governance_sha256,
        artifact_sha256: sha256_hex(&bytes),
    });
    Ok(Some(PreparedSegment { bytes, chain }))
}

fn read_exact(
    root: &Path,
    dir: &str,
    name: &str,
    hash: &str,
    limit: usize,
) -> Result<Vec<u8>, ProviderGenerationError> {
    let path = root.join(dir).join(name);
    let meta = fs::symlink_metadata(&path).map_err(|source| io_error(&path, source))?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > limit as u64 {
        return Err(invalid());
    }
    let bytes = read_artifact(root, None, &path, limit)?;
    if sha256_hex(&bytes) != hash {
        return Err(invalid());
    }
    Ok(bytes.to_vec())
}

pub(super) fn restore(
    root: &Path,
    selector: &WireSelector,
    current: &GovernedMemoryProjection,
    chain: &Chain,
) -> Result<RecoveredGovernedMemory, ProviderGenerationError> {
    chain.validate(selector)?;
    let base_governance = read_exact(
        root,
        GOVERNANCE_GENERATIONS_DIR,
        &governance_generation_filename(chain.base.generation),
        &chain.base.governance_sha256,
        MAX_GOVERNED_MEMORY_PROJECTION_BYTES,
    )?;
    let authority = decode_governed_memory_projection(&base_governance, &current.tenant)?;
    let base_bytes = read_exact(
        root,
        PROVIDER_GENERATIONS_DIR,
        &provider_generation_filename(chain.base.generation),
        &chain.base.artifact_sha256,
        crate::recovery::MAX_RECOVERY_IMAGE_BYTES,
    )?;
    let base = restore_governed_memory(
        base_bytes.as_slice(),
        parse_digest(&chain.base.image_sha256)?,
        &authority,
        selector.config,
    )?;
    let mut records = base.source_records().to_vec();
    drop(base);
    drop(base_bytes);
    let mut ids: BTreeSet<_> = records.iter().map(|r| r.asset_id.clone()).collect();
    let mut vector_bytes = records.iter().map(|r| r.embedding.len() * 4).sum::<usize>();
    let mut payload_bytes = records.iter().map(|r| r.payload.len()).sum::<usize>();
    let mut previous = &chain.base;
    for pin in &chain.segments {
        let bytes = read_exact(
            root,
            PROVIDER_GENERATIONS_DIR,
            &provider_generation_filename(pin.generation),
            &pin.artifact_sha256,
            MAX_DELTA_BYTES,
        )?;
        let delta: Delta = serde_json::from_slice(&bytes).map_err(ProviderGenerationError::Json)?;
        if serde_json::to_vec(&delta).map_err(ProviderGenerationError::Json)? != bytes
            || delta.version != 1
            || delta.tenant != selector.tenant
            || delta.config != selector.config
            || delta.generation != pin.generation
            || delta.parent_image_sha256 != previous.image_sha256
            || delta.image_sha256 != pin.image_sha256
            || delta.governance_sha256 != pin.governance_sha256
            || delta.prefix_rows != records.len()
            || delta.rows.is_empty()
            || delta.rows.len() > MAX_APPEND
            || records.len() + delta.rows.len() > MAX_ROWS
        {
            return Err(invalid());
        }
        // Every generation's authority artifact remains immutable and pinned;
        // the final canonical image verifies the complete ordered population.
        read_exact(
            root,
            GOVERNANCE_GENERATIONS_DIR,
            &governance_generation_filename(pin.generation),
            &pin.governance_sha256,
            MAX_GOVERNED_MEMORY_PROJECTION_BYTES,
        )?;
        for row in delta.rows {
            if row.asset_id.len() > 4096
                || row.payload.is_empty()
                || row.embedding_bits.len() != selector.config.dimension
            {
                return Err(invalid());
            }
            vector_bytes = vector_bytes
                .checked_add(row.embedding_bits.len() * 4)
                .ok_or_else(invalid)?;
            payload_bytes = payload_bytes
                .checked_add(row.payload.len())
                .ok_or_else(invalid)?;
            if vector_bytes > MAX_VECTORS || payload_bytes > MAX_PAYLOADS {
                return Err(invalid());
            }
            let asset_id = MemoryAssetId::new(row.asset_id).map_err(|_| invalid())?;
            if !ids.insert(asset_id.clone()) {
                return Err(invalid());
            }
            let embedding: Vec<_> = row.embedding_bits.into_iter().map(f32::from_bits).collect();
            if embedding.iter().any(|v| !v.is_finite()) {
                return Err(invalid());
            }
            records.push(RecoveryRecord {
                asset_id,
                embedding,
                payload: row.payload,
                forgotten: false,
            });
        }
        previous = pin;
    }
    let image = RecoveryImage::capture(current, selector.config, &records)?;
    if hex_digest(image.digest()) != selector.image_sha256 {
        return Err(invalid());
    }
    restore_governed_memory(image.as_bytes(), image.digest(), current, selector.config)
        .map_err(ProviderGenerationError::Recovery)
}
