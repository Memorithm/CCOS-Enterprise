//! Operator review of accepted evidence: list what is stored and promote trust.
//!
//! [`crate::accepted_write`] stores every new asset as `Unverified`, and the
//! served `VerifiedOnly` recall therefore ignores it. This module is the
//! independent governance transition that write path refers to. It is offline
//! and local: the caller holds the exclusive provider lock, and no served tool
//! or permission is derived from it. The transition changes trust metadata only;
//! payloads, vectors, lineage and purge history are carried over unchanged.

use std::collections::BTreeSet;

use ccos_enterprise_memory::{
    MemoryAssetId, MemoryAssetState, MemoryTrustMetadata, MemoryValidationState,
};
use ccos_enterprise_tenancy::TenantId;

use crate::generation::{PreparedAdvance, ProviderGenerationError, ProviderGenerationStore};

/// Longest accepted verification reference, in bytes.
pub const MAX_VERIFICATION_REF_BYTES: usize = 1024;

/// One stored asset as shown to the operator who decides on its trust.
#[derive(Debug, Clone, Copy)]
pub struct OperatorRecord<'a> {
    pub asset_id: &'a MemoryAssetId,
    /// Lineage eligibility; an inactive asset can never be promoted.
    pub state: MemoryAssetState,
    pub trust: MemoryValidationState,
    /// Exact stored bytes; empty once the asset has been physically purged.
    pub payload: &'a [u8],
    pub purged: bool,
}

/// Prepared trust promotion, bound to the exact generation it was built from.
#[derive(Debug)]
pub struct PreparedVerification {
    advance: PreparedAdvance,
    promoted: usize,
}

/// Returned only after the new generation has been reopened from disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationReceipt {
    pub generation: u64,
    pub image_digest: [u8; 32],
    /// Assets whose trust changed. Assets that were already verified are not counted.
    pub promoted: usize,
}

impl ProviderGenerationStore {
    /// Every stored asset in insertion order, whatever its trust or state.
    ///
    /// This is an administrative view for the holder of the provider root. It
    /// must never back a served recall, which stays limited to verified assets.
    pub fn operator_records(&self) -> impl Iterator<Item = OperatorRecord<'_>> {
        let authority = self.governance();
        self.recovered()
            .source_records()
            .iter()
            .filter_map(move |record| {
                Some(OperatorRecord {
                    asset_id: &record.asset_id,
                    state: authority.graph.state(&record.asset_id)?,
                    trust: authority.trust.get(&record.asset_id)?.state(),
                    payload: &record.payload,
                    purged: record.is_physically_purged(),
                })
            })
    }

    /// Build the next generation with `asset_ids` promoted to `Verified`.
    ///
    /// No file is changed here. The whole request is refused when any asset is
    /// unknown, inactive or forgotten, when it is disputed or quarantined, or
    /// when one of its parents is neither verified nor part of the same request.
    /// Assets that are already verified are left untouched.
    pub fn prepare_verification(
        &self,
        admitted_tenant: &TenantId,
        asset_ids: &BTreeSet<MemoryAssetId>,
        verification_ref: &str,
    ) -> Result<PreparedVerification, ProviderGenerationError> {
        if admitted_tenant != self.tenant() {
            return Err(ProviderGenerationError::TenantMismatch);
        }
        if asset_ids.is_empty() {
            return Err(ProviderGenerationError::Invalid(
                "verification requires at least one asset",
            ));
        }
        if verification_ref.trim().is_empty()
            || verification_ref.len() > MAX_VERIFICATION_REF_BYTES
            || verification_ref.chars().any(char::is_control)
        {
            return Err(ProviderGenerationError::Invalid(
                "verification reference is empty, too long or contains control characters",
            ));
        }
        let live: BTreeSet<&MemoryAssetId> = self
            .recovered()
            .source_records()
            .iter()
            .filter(|record| !record.forgotten)
            .map(|record| &record.asset_id)
            .collect();
        let current = self.governance();
        let mut authority = current.clone();
        let mut promoted = 0;
        for id in asset_ids {
            let descriptor =
                current
                    .graph
                    .descriptor(id)
                    .ok_or(ProviderGenerationError::Invalid(
                        "unknown verification asset",
                    ))?;
            if current.graph.state(id) != Some(MemoryAssetState::Active) || !live.contains(id) {
                return Err(ProviderGenerationError::Invalid(
                    "only active, stored assets can be verified",
                ));
            }
            let is_verified = |parent: &MemoryAssetId| {
                asset_ids.contains(parent)
                    || current
                        .trust
                        .get(parent)
                        .is_some_and(|trust| trust.state() == MemoryValidationState::Verified)
            };
            if !descriptor.lineage.parents().all(is_verified) {
                return Err(ProviderGenerationError::Invalid(
                    "an asset cannot be verified before its parents",
                ));
            }
            let trust = current
                .trust
                .get(id)
                .ok_or(ProviderGenerationError::Invalid(
                    "verification asset has no trust record",
                ))?;
            match trust.state() {
                MemoryValidationState::Verified => continue,
                MemoryValidationState::Unverified | MemoryValidationState::Corroborated => {}
                MemoryValidationState::Disputed | MemoryValidationState::Quarantined => {
                    return Err(ProviderGenerationError::Invalid(
                        "disputed or quarantined assets cannot be verified",
                    ));
                }
            }
            let references = trust
                .verification_refs()
                .map(str::to_owned)
                .chain([verification_ref.to_owned()]);
            let next = MemoryTrustMetadata::new(
                MemoryValidationState::Verified,
                trust.source_count(),
                trust.independent_source_count(),
                trust.contradiction_count(),
                references,
            )
            .map_err(|_| ProviderGenerationError::Invalid("inconsistent trust record"))?;
            authority.trust.insert(id.clone(), next);
            promoted += 1;
        }
        if promoted == 0 {
            return Err(ProviderGenerationError::Invalid(
                "every selected asset is already verified",
            ));
        }
        let advance =
            self.prepare_advance(&authority, self.config(), self.recovered().source_records())?;
        Ok(PreparedVerification { advance, promoted })
    }

    /// Publish a prepared promotion as the next generation and reopen it.
    ///
    /// The owner is consumed. A preparation from another generation is refused
    /// before anything is written.
    pub fn commit_prepared_verification(
        self,
        prepared: PreparedVerification,
    ) -> Result<(Self, VerificationReceipt), ProviderGenerationError> {
        let next = self.commit_advance(prepared.advance)?;
        let receipt = VerificationReceipt {
            generation: next.generation(),
            image_digest: next.recovered().digest(),
            promoted: prepared.promoted,
        };
        Ok((next, receipt))
    }
}
