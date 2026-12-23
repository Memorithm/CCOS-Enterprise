//! Write-side generation staging for accepted governed evidence.
//!
//! This module deliberately starts with the narrowest authoritative mutation:
//! one new tenant-wide root evidence asset. The caller supplies identity,
//! evidence reference, embedding and payload; space, stratum and trust are not
//! caller-controlled. New evidence is `Unverified` and therefore does not enter
//! the served `VerifiedOnly` context until an independent governance transition
//! promotes its trust state.

use ccos_enterprise_memory::{
    MemoryAssetDescriptor, MemoryAssetId, MemoryError, MemoryEvidenceRef, MemoryGraphError,
    MemoryLineage, MemorySpace, MemoryStratum, MemoryTrustMetadata, MemoryValidationState,
};

use crate::generation::{PreparedAdvance, ProviderGenerationError, ProviderGenerationStore};
use crate::recovery::RecoveryRecord;

/// Complete semantic input for one already-admitted direct evidence write.
#[derive(Debug, Clone, PartialEq)]
pub struct AcceptedEvidenceWrite {
    pub asset_id: MemoryAssetId,
    pub evidence: MemoryEvidenceRef,
    pub embedding: Vec<f32>,
    pub payload: Vec<u8>,
}

/// Prepared next population, bound to the exact generation from which it arose.
///
/// Preparation is side-effect-free. The fields are private so callers cannot
/// substitute another authority, population or provider configuration before
/// committing it.
#[derive(Debug)]
pub struct PreparedEvidenceGeneration {
    advance: PreparedAdvance,
    asset_id: MemoryAssetId,
}

/// Maximum number of already admitted direct-evidence records staged in
/// one atomic generation. This does not grant permission to ingest records.
pub const MAX_EVIDENCE_BATCH: usize = 256;

/// One bounded batch of admitted evidence, opaque until commit. No additional
/// authority or input fields are exposed; the same validated image is published.
#[derive(Debug)]
pub struct PreparedEvidenceBatch {
    advance: PreparedAdvance,
    asset_ids: Vec<MemoryAssetId>,
}

/// One generation receipt per accepted asset, in input order.
pub type EvidenceBatchReceipts = Vec<EvidenceGenerationReceipt>;

/// Durable receipt returned only after the selector has advanced and the newly
/// selected generation has been reopened from disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceGenerationReceipt {
    pub generation: u64,
    pub asset_id: MemoryAssetId,
    pub image_digest: [u8; 32],
}

#[derive(Debug)]
pub enum AcceptedEvidenceWriteError {
    DuplicateAsset(MemoryAssetId),
    EmptyPayload,
    InvalidBatchSize,
    Memory(MemoryError),
    Lineage(MemoryGraphError),
    StalePreparation,
    Generation(ProviderGenerationError),
}

impl std::fmt::Display for AcceptedEvidenceWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DuplicateAsset(id) => {
                write!(f, "governed evidence asset already exists: {}", id.as_str())
            }
            Self::EmptyPayload => f.write_str("governed evidence payload must not be empty"),
            Self::InvalidBatchSize => {
                f.write_str("governed evidence batch must contain 1..=256 records")
            }
            Self::Memory(error) => write!(f, "governed evidence input: {error}"),
            Self::Lineage(error) => write!(f, "governed evidence lineage: {error}"),
            Self::StalePreparation => f.write_str(
                "prepared evidence generation no longer matches selected provider state",
            ),
            Self::Generation(error) => write!(f, "governed evidence generation: {error}"),
        }
    }
}

impl std::error::Error for AcceptedEvidenceWriteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Memory(error) => Some(error),
            Self::Lineage(error) => Some(error),
            Self::Generation(error) => Some(error),
            _ => None,
        }
    }
}

impl From<MemoryError> for AcceptedEvidenceWriteError {
    fn from(value: MemoryError) -> Self {
        Self::Memory(value)
    }
}

impl From<MemoryGraphError> for AcceptedEvidenceWriteError {
    fn from(value: MemoryGraphError) -> Self {
        Self::Lineage(value)
    }
}

impl From<ProviderGenerationError> for AcceptedEvidenceWriteError {
    fn from(value: ProviderGenerationError) -> Self {
        Self::Generation(value)
    }
}

impl ProviderGenerationStore {
    /// Validate one write and build the complete next generation in memory.
    ///
    /// No file or provider mutation occurs here. The descriptor space is always
    /// tenant-wide, the stratum is always direct Evidence and trust is always
    /// Unverified. An opaque evidence reference is provenance, not proof of
    /// truth or verification.
    pub fn prepare_unverified_evidence(
        &self,
        write: AcceptedEvidenceWrite,
    ) -> Result<PreparedEvidenceGeneration, AcceptedEvidenceWriteError> {
        let batch = self.prepare_unverified_evidence_batch(vec![write])?;
        let mut asset_ids = batch.asset_ids;
        let asset_id = asset_ids
            .pop()
            .ok_or(AcceptedEvidenceWriteError::InvalidBatchSize)?;
        Ok(PreparedEvidenceGeneration {
            advance: batch.advance,
            asset_id,
        })
    }

    /// The caller must independently admit every record under the existing
    /// tenant, policy, budget and audit contract. This is a storage primitive,
    /// not a new served tool or permission. No partial acceptance or write.
    pub fn prepare_unverified_evidence_batch(
        &self,
        writes: Vec<AcceptedEvidenceWrite>,
    ) -> Result<PreparedEvidenceBatch, AcceptedEvidenceWriteError> {
        if writes.is_empty() || writes.len() > MAX_EVIDENCE_BATCH {
            return Err(AcceptedEvidenceWriteError::InvalidBatchSize);
        }
        // Reject cheap structural errors before cloning the current population.
        // The input is owned by the caller, but no new full copy is needed for
        // duplicates, empty payload, or a duplicate within the batch.
        let mut seen = std::collections::BTreeSet::new();
        for write in &writes {
            if write.payload.is_empty() {
                return Err(AcceptedEvidenceWriteError::EmptyPayload);
            }
            if self
                .governance()
                .graph
                .descriptor(&write.asset_id)
                .is_some()
                || !seen.insert(&write.asset_id)
            {
                return Err(AcceptedEvidenceWriteError::DuplicateAsset(
                    write.asset_id.clone(),
                ));
            }
        }
        let mut authority = self.governance().clone();
        let mut records = self.recovered().source_records().to_vec();
        let mut asset_ids = Vec::with_capacity(writes.len());
        for write in writes {
            let descriptor = MemoryAssetDescriptor::new(
                write.asset_id.clone(),
                MemorySpace::Tenant,
                MemoryStratum::Evidence,
                MemoryLineage::root([write.evidence])?,
            )?;
            authority.graph.register(descriptor)?;
            if authority
                .trust
                .insert(write.asset_id.clone(), MemoryTrustMetadata::unverified(1))
                .is_some()
            {
                return Err(AcceptedEvidenceWriteError::DuplicateAsset(write.asset_id));
            }
            records.push(RecoveryRecord {
                asset_id: write.asset_id.clone(),
                embedding: write.embedding,
                payload: write.payload,
                forgotten: false,
            });
            asset_ids.push(write.asset_id);
        }
        let advance = self.prepare_advance(&authority, self.config(), &records)?;
        Ok(PreparedEvidenceBatch { advance, asset_ids })
    }

    /// One selector advance and reopen for the entire accepted input batch.
    /// An uncertain publication error remains an uncertain outcome. No replay.
    pub fn commit_prepared_evidence_batch(
        self,
        prepared: PreparedEvidenceBatch,
    ) -> Result<(Self, EvidenceBatchReceipts), AcceptedEvidenceWriteError> {
        if !self.matches_prepared_advance(&prepared.advance) {
            return Err(AcceptedEvidenceWriteError::StalePreparation);
        }
        let next = self.commit_advance(prepared.advance)?;
        let generation = next.generation();
        let image_digest = next.recovered().digest();
        let receipts = prepared
            .asset_ids
            .into_iter()
            .map(|asset_id| EvidenceGenerationReceipt {
                generation,
                asset_id,
                image_digest,
            })
            .collect();
        Ok((next, receipts))
    }

    /// Commit a previously prepared complete population as the next generation.
    ///
    /// The owner is consumed. A preparation from another generation or digest is
    /// refused before publication. Once publication begins, its existing selector-
    /// last protocol and uncertain-publication rules apply.
    pub fn commit_prepared_evidence(
        self,
        prepared: PreparedEvidenceGeneration,
    ) -> Result<(Self, EvidenceGenerationReceipt), AcceptedEvidenceWriteError> {
        if !self.matches_prepared_advance(&prepared.advance) {
            return Err(AcceptedEvidenceWriteError::StalePreparation);
        }
        let asset_id = prepared.asset_id;
        let next = self.commit_advance(prepared.advance)?;
        let receipt = EvidenceGenerationReceipt {
            generation: next.generation(),
            asset_id,
            image_digest: next.recovered().digest(),
        };
        Ok((next, receipt))
    }

    /// Verify a bounded set of receipts from the current selected generation.
    ///
    /// The caller must know which assets were requested. This verifies every
    /// distinct supplied receipt, not that it is the entire original batch.
    /// Scan the authoritative population once rather than once per receipt.
    pub fn matches_evidence_batch_receipts(&self, receipts: &[EvidenceGenerationReceipt]) -> bool {
        if receipts.is_empty() || receipts.len() > MAX_EVIDENCE_BATCH {
            return false;
        }
        let mut missing = std::collections::BTreeSet::new();
        let digest = self.recovered().digest();
        for receipt in receipts {
            if receipt.generation != self.generation()
                || receipt.image_digest != digest
                || !self.is_current_unverified_evidence(&receipt.asset_id)
                || !missing.insert(&receipt.asset_id)
            {
                return false;
            }
        }
        for record in self.recovered().source_records() {
            if !record.forgotten {
                missing.remove(&record.asset_id);
                if missing.is_empty() {
                    return true;
                }
            }
        }
        false
    }

    fn is_current_unverified_evidence(&self, asset_id: &MemoryAssetId) -> bool {
        self.governance()
            .graph
            .descriptor(asset_id)
            .is_some_and(|descriptor| {
                descriptor.space == MemorySpace::Tenant
                    && descriptor.stratum == MemoryStratum::Evidence
            })
            && self
                .governance()
                .trust
                .get(asset_id)
                .is_some_and(|trust| trust.state() == MemoryValidationState::Unverified)
    }

    /// Check a durable write receipt against the generation selected after a
    /// restart. The provider image digest binds the complete ordered population;
    /// the asset must also exist in both governance and the recovered source rows
    /// with the fixed Unverified state assigned by this write path.
    pub fn matches_evidence_receipt(&self, receipt: &EvidenceGenerationReceipt) -> bool {
        self.generation() == receipt.generation
            && self.recovered().digest() == receipt.image_digest
            && self.is_current_unverified_evidence(&receipt.asset_id)
            && self
                .recovered()
                .source_records()
                .iter()
                .any(|record| record.asset_id == receipt.asset_id && !record.forgotten)
    }
}
