//! Canonical, backend-independent data model for the CCOS Enterprise Knowledge Plane.
//!
//! The model deliberately contains no storage, network, vector or graph-database code.
//! Every object is tenant-scoped and serializable so the journal can replay into the
//! same canonical state regardless of the projection backends attached later.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt;

pub use ccos_enterprise_tenancy::TenantId;
use serde::{Deserialize, Deserializer, Serialize};

macro_rules! id_type {
    ($name:ident) => {
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        pub struct $name(pub String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Self {
                Self(value.into())
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl From<&str> for $name {
            fn from(value: &str) -> Self {
                Self(value.to_owned())
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

id_type!(EntityId);
id_type!(FactId);
id_type!(RelationId);
id_type!(SourceId);
id_type!(EvidenceId);
id_type!(ConflictId);
id_type!(RuleId);
id_type!(InferenceId);
id_type!(DecisionId);
id_type!(NamespaceId);

/// Milliseconds since the Unix epoch, used only for world/source time.
///
/// Replay ordering never relies on wall-clock time; transaction time is the journal
/// sequence carried by [`FactRecord::asserted_at`] and related records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UnixMillis(pub i64);

/// Half-open valid-time interval `[valid_from, valid_until)`.
/// `None` means unbounded on that side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ValidityInterval {
    pub valid_from: Option<UnixMillis>,
    pub valid_until: Option<UnixMillis>,
}

impl ValidityInterval {
    pub const fn unbounded() -> Self {
        Self {
            valid_from: None,
            valid_until: None,
        }
    }

    pub fn validate(self) -> Result<(), TemporalError> {
        if let (Some(from), Some(until)) = (self.valid_from, self.valid_until) {
            if from >= until {
                return Err(TemporalError::EmptyOrNegativeInterval { from, until });
            }
        }
        Ok(())
    }

    pub fn contains(self, at: UnixMillis) -> bool {
        self.valid_from.is_none_or(|from| at >= from)
            && self.valid_until.is_none_or(|until| at < until)
    }

    pub fn overlaps(self, other: Self) -> bool {
        let self_before_other = match (self.valid_until, other.valid_from) {
            (Some(until), Some(from)) => until <= from,
            _ => false,
        };
        let other_before_self = match (other.valid_until, self.valid_from) {
            (Some(until), Some(from)) => until <= from,
            _ => false,
        };
        !self_before_other && !other_before_self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemporalError {
    EmptyOrNegativeInterval { from: UnixMillis, until: UnixMillis },
}

impl fmt::Display for TemporalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyOrNegativeInterval { from, until } => write!(
                f,
                "valid-time interval is empty or negative: {}..{}",
                from.0, until.0
            ),
        }
    }
}

impl std::error::Error for TemporalError {}

/// Trust is a property of the source, not a claim that every assertion from it is true.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SourceTrust {
    Authoritative,
    Internal,
    External,
    Untrusted,
}

/// Separates authoritative knowledge from observations and model-produced material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AssertionKind {
    Authoritative,
    Observation,
    Inference,
    LlmOutput,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRecord {
    pub id: SourceId,
    pub tenant: TenantId,
    pub locator: String,
    pub content_hash: Option<String>,
    pub trust: SourceTrust,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRecord {
    pub id: EvidenceId,
    pub tenant: TenantId,
    pub source: SourceId,
    pub locator: Option<String>,
    pub content_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityRecord {
    pub id: EntityId,
    pub tenant: TenantId,
    pub namespace: Option<NamespaceId>,
    pub entity_type: String,
    pub label: Option<String>,
    pub evidence: BTreeSet<EvidenceId>,
    pub kind: AssertionKind,
}

/// Canonical JSON number spelling.
///
/// The inner string is private. Construction parses JSON-number syntax and serializes the
/// parsed number back to one spelling. Deserialization repeats the same constructor, so a
/// journal cannot materialize an unchecked number representation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct CanonicalNumber(String);

impl CanonicalNumber {
    pub fn new(value: impl Into<String>) -> Result<Self, LiteralError> {
        let value = value.into();
        let parsed: serde_json::Value =
            serde_json::from_str(&value).map_err(|_| LiteralError::InvalidNumber(value.clone()))?;
        match parsed {
            serde_json::Value::Number(number) => Ok(Self(number.to_string())),
            _ => Err(LiteralError::InvalidNumber(value)),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for CanonicalNumber {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

/// Canonical JSON text with recursively sorted object keys and no insignificant whitespace.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct CanonicalJson(String);

impl CanonicalJson {
    pub fn new(value: impl Into<String>) -> Result<Self, LiteralError> {
        let value = value.into();
        let parsed: serde_json::Value = serde_json::from_str(&value)
            .map_err(|error| LiteralError::InvalidJson(error.to_string()))?;
        Ok(Self(canonical_json_v1(&parsed)?))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for CanonicalJson {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CanonicalLiteral {
    Null,
    Bool(bool),
    Number(CanonicalNumber),
    String(String),
    Json(CanonicalJson),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiteralError {
    InvalidNumber(String),
    InvalidJson(String),
}

impl fmt::Display for LiteralError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidNumber(value) => write!(f, "invalid JSON number {value:?}"),
            Self::InvalidJson(detail) => write!(f, "invalid JSON value: {detail}"),
        }
    }
}

impl std::error::Error for LiteralError {}

/// Serialize an already parsed JSON value using the existing Knowledge V1 format.
///
/// Object keys use Rust string order recursively; array order, JSON string
/// escaping and serde_json number display are preserved. This is not RFC 8785.
/// Parsing policy (including duplicate raw object keys) belongs to the caller.
pub fn canonical_json_v1(value: &serde_json::Value) -> Result<String, LiteralError> {
    let mut output = Vec::new();
    write_canonical_json_v1(value, &mut output)
        .map_err(|error| LiteralError::InvalidJson(error.to_string()))?;
    String::from_utf8(output).map_err(|error| LiteralError::InvalidJson(error.to_string()))
}

fn write_canonical_json_v1(
    value: &serde_json::Value,
    output: &mut Vec<u8>,
) -> Result<(), serde_json::Error> {
    use serde_json::Value;
    match value {
        Value::Null => output.extend_from_slice(b"null"),
        Value::Bool(value) => {
            output.extend_from_slice(if *value { b"true" } else { b"false" });
        }
        Value::Number(value) => output.extend_from_slice(value.to_string().as_bytes()),
        Value::String(value) => serde_json::to_writer(&mut *output, value)?,
        Value::Array(values) => {
            output.push(b'[');
            for (index, value) in values.iter().enumerate() {
                if index != 0 {
                    output.push(b',');
                }
                write_canonical_json_v1(value, output)?;
            }
            output.push(b']');
        }
        Value::Object(values) => {
            output.push(b'{');
            let mut entries: Vec<_> = values.iter().collect();
            entries.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
            for (index, (key, value)) in entries.into_iter().enumerate() {
                if index != 0 {
                    output.push(b',');
                }
                serde_json::to_writer(&mut *output, key)?;
                output.push(b':');
                write_canonical_json_v1(value, output)?;
            }
            output.push(b'}');
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FactObject {
    Entity(EntityId),
    /// Legacy untyped literal retained for journal/API compatibility.
    Literal(String),
    /// Canonical typed literal used by schema-gated Knowledge promotion.
    Typed(CanonicalLiteral),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactAssertion {
    pub id: FactId,
    pub tenant: TenantId,
    pub subject: EntityId,
    pub predicate: String,
    pub object: FactObject,
    pub validity: ValidityInterval,
    pub evidence: BTreeSet<EvidenceId>,
    pub kind: AssertionKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactRecord {
    pub assertion: FactAssertion,
    /// Transaction time: journal sequence at which the assertion became visible.
    pub asserted_at: u64,
    /// Transaction time: journal sequence at which the assertion stopped being current.
    pub invalidated_at: Option<u64>,
}

impl FactRecord {
    pub fn visible_at_transaction(&self, sequence: u64) -> bool {
        self.asserted_at <= sequence && self.invalidated_at.is_none_or(|at| sequence < at)
    }

    pub fn visible_at(&self, valid_time: UnixMillis, transaction_sequence: u64) -> bool {
        self.visible_at_transaction(transaction_sequence)
            && self.assertion.validity.contains(valid_time)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelationAssertion {
    pub id: RelationId,
    pub tenant: TenantId,
    pub from: EntityId,
    pub relation: String,
    pub to: EntityId,
    pub validity: ValidityInterval,
    pub evidence: BTreeSet<EvidenceId>,
    pub kind: AssertionKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelationRecord {
    pub assertion: RelationAssertion,
    pub asserted_at: u64,
    pub invalidated_at: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictReason {
    CompetingObjects {
        subject: EntityId,
        predicate: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictResolution {
    PreferFact(FactId),
    SupersededBy(FactId),
    Dismissed { justification: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictRecord {
    pub id: ConflictId,
    pub tenant: TenantId,
    pub facts: BTreeSet<FactId>,
    pub reason: ConflictReason,
    pub detected_at: u64,
    pub resolution: Option<ConflictResolution>,
    pub resolved_at: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validity_is_half_open() {
        let interval = ValidityInterval {
            valid_from: Some(UnixMillis(10)),
            valid_until: Some(UnixMillis(20)),
        };
        assert!(interval.contains(UnixMillis(10)));
        assert!(interval.contains(UnixMillis(19)));
        assert!(!interval.contains(UnixMillis(20)));
    }

    #[test]
    fn touching_intervals_do_not_overlap() {
        let left = ValidityInterval {
            valid_from: Some(UnixMillis(0)),
            valid_until: Some(UnixMillis(10)),
        };
        let right = ValidityInterval {
            valid_from: Some(UnixMillis(10)),
            valid_until: Some(UnixMillis(20)),
        };
        assert!(!left.overlaps(right));
    }

    #[test]
    fn invalid_interval_is_refused() {
        let interval = ValidityInterval {
            valid_from: Some(UnixMillis(10)),
            valid_until: Some(UnixMillis(10)),
        };
        assert!(interval.validate().is_err());
    }

    #[test]
    fn typed_number_and_json_are_canonicalized() {
        assert_eq!(CanonicalNumber::new("42").unwrap().as_str(), "42");
        assert_eq!(
            CanonicalJson::new("{\"z\":1,\"a\":[2,1]}")
                .unwrap()
                .as_str(),
            "{\"a\":[2,1],\"z\":1}"
        );
    }

    #[test]
    fn canonical_v1_frozen_wire_preserves_numbers_escaping_and_array_order() {
        let input = r#"{"é":"\u0000\n","z":-0.0,"a":[18446744073709551615,{"z":false,"a":"é"},-9223372036854775808],"😀":[]}"#;
        let expected = r#"{"a":[18446744073709551615,{"a":"é","z":false},-9223372036854775808],"z":-0.0,"é":"\u0000\n","😀":[]}"#;
        let value: serde_json::Value = serde_json::from_str(input).unwrap();
        assert_eq!(canonical_json_v1(&value).unwrap(), expected);
        assert_eq!(CanonicalJson::new(input).unwrap().as_str(), expected);
        let round_trip: serde_json::Value = serde_json::from_str(expected).unwrap();
        assert_eq!(canonical_json_v1(&round_trip).unwrap(), expected);
    }

    #[test]
    fn typed_wrappers_revalidate_on_deserialization() {
        let number: CanonicalNumber = serde_json::from_str("\"1e2\"").unwrap();
        assert_ne!(number.as_str(), "1e2");
        let json: CanonicalJson = serde_json::from_str("\"{\\\"z\\\":1,\\\"a\\\":2}\"").unwrap();
        assert_eq!(json.as_str(), "{\"a\":2,\"z\":1}");
        assert!(serde_json::from_str::<CanonicalNumber>("\"not-a-number\"").is_err());
    }
}
