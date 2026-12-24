//! Removal of files left by a publication that never reached the selector.
//!
//! A generation becomes authoritative only when `provider-current.json` names
//! it, and the selector is always replaced last. A process stopped before that
//! leaves complete or partial artifacts numbered above the selected generation.
//! They were never acknowledged, and they are not harmless: the next write
//! reuses the same number and refuses the collision, so one interrupted write
//! would block every later one.

use super::*;

impl ProviderGenerationStore {
    /// Delete artifacts above the selected generation and stale temporary files.
    ///
    /// Call it after an interrupted process, before the next write. This owner
    /// holds the exclusive lock, so no publication can be in progress. Returns
    /// how many files were removed. Calling it again removes nothing.
    pub fn discard_interrupted_writes(&self) -> Result<usize, ProviderGenerationError> {
        let mut removed = remove_matching(&self.root, encrypted_artifacts::temporary_name)?;
        for (directory, governance) in [
            (PROVIDER_GENERATIONS_DIR, false),
            (GOVERNANCE_GENERATIONS_DIR, true),
        ] {
            let directory = self.root.join(directory);
            // Legacy stores keep their governance elsewhere.
            if governance && matches!(self.governance, GenerationGovernance::Legacy(_)) {
                continue;
            }
            ensure_directory(&directory)?;
            removed += remove_matching(&directory, |name| {
                encrypted_artifacts::temporary_name(name)
                    || purge::generation_number(name, governance)
                        .is_some_and(|number| number > self.generation)
            })?;
        }
        Ok(removed)
    }
}

fn remove_matching(
    directory: &Path,
    obsolete: impl Fn(&str) -> bool,
) -> Result<usize, ProviderGenerationError> {
    let mut removed = 0;
    for entry in fs::read_dir(directory).map_err(|source| io_error(directory, source))? {
        let entry = entry.map_err(|source| io_error(directory, source))?;
        if !entry.file_name().to_str().is_some_and(&obsolete) {
            continue;
        }
        let path = entry.path();
        let kind = entry
            .file_type()
            .map_err(|source| io_error(&path, source))?;
        if !kind.is_file() {
            return Err(ProviderGenerationError::Invalid(
                "interrupted artifact is not a regular file",
            ));
        }
        fs::remove_file(&path).map_err(|source| io_error(&path, source))?;
        removed += 1;
    }
    if removed > 0 {
        sync_directory(directory)?;
    }
    Ok(removed)
}
