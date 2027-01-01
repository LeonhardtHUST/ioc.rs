//! In-memory plan-record v1 codec. Integrity and freshness are not authorization.
//! No filesystem, clock, path authorization, normalization or apply operations.
use crate::addr::{NormalizedPlanInput, plan_payload};
use ioc_core::sha256::sha256_hex;
use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value, json};
use std::fmt;
use thiserror::Error;

/// ARCH T-R5-02: plan lifetime is 30 minutes; age >= 1800 is expired.
pub const PLAN_TTL_SECS: u64 = 1800;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PlanRecordError {
    #[error("invalid plan id")]
    InvalidId,
    #[error("invalid plan payload structure")]
    InvalidPayload,
    #[error("unsupported record JSON domain")]
    UnsupportedJson,
    #[error("invalid JSON record")]
    InvalidRecord,
    #[error("unsupported record version")]
    UnsupportedVersion,
    #[error("address binding mismatch")]
    BindingMismatch,
    #[error("record checksum mismatch")]
    IntegrityMismatch,
    #[error("creation timestamp is in the future")]
    FutureTimestamp,
    #[error("time moved below trusted observation")]
    ClockRollback,
    #[error("short plan id collision")]
    AddressCollision,
    #[error("same address binds a different payload")]
    PayloadConflict,
    #[error("candidate timestamp must equal explicit now")]
    CandidateTimeMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanId(String);
impl PlanId {
    pub fn new(text: &str) -> Result<Self, PlanRecordError> {
        if lower_hex(text, 12) {
            Ok(Self(text.to_owned()))
        } else {
            Err(PlanRecordError::InvalidId)
        }
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
fn lower_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// A syntactically checked successful-data shape, not proof of business validity.
#[derive(Debug, Clone)]
pub struct CheckedPlanPayload {
    data: Value,
    id: PlanId,
    binding: String,
}
impl CheckedPlanPayload {
    pub fn validate_data(data: Value) -> Result<Self, PlanRecordError> {
        stable_json(&data)?;
        let obj = data.as_object().ok_or(PlanRecordError::InvalidPayload)?;
        let text = |key| {
            obj.get(key)
                .and_then(Value::as_str)
                .ok_or(PlanRecordError::InvalidPayload)
        };
        let id = PlanId::new(text("plan_id")?)?;
        let changes = obj
            .get("changes_echo")
            .ok_or(PlanRecordError::InvalidPayload)?;
        let change_count = changes
            .as_array()
            .ok_or(PlanRecordError::InvalidPayload)?
            .len() as u64;
        if !(1..=200).contains(&change_count) {
            return Err(PlanRecordError::InvalidPayload);
        }
        let input = NormalizedPlanInput::from_normalized(
            text("ioc_path")?,
            text("source_sha256")?,
            changes,
        )
        .map_err(|_| PlanRecordError::InvalidPayload)?;
        let binding =
            sha256_hex(&plan_payload(&input).map_err(|_| PlanRecordError::InvalidPayload)?);
        if id.as_str() != &binding[..12] {
            return Err(PlanRecordError::BindingMismatch);
        }
        let steps = obj
            .get("expanded_steps")
            .and_then(Value::as_array)
            .ok_or(PlanRecordError::InvalidPayload)?;
        for (idx, step) in steps.iter().enumerate() {
            let s = step.as_object().ok_or(PlanRecordError::InvalidPayload)?;
            let verb = s
                .get("verb")
                .and_then(Value::as_str)
                .ok_or(PlanRecordError::InvalidPayload)?;
            let args = s
                .get("args")
                .and_then(Value::as_array)
                .ok_or(PlanRecordError::InvalidPayload)?;
            let kind = s
                .get("kind")
                .and_then(Value::as_str)
                .ok_or(PlanRecordError::InvalidPayload)?;
            let from = s
                .get("from_change")
                .and_then(Value::as_u64)
                .ok_or(PlanRecordError::InvalidPayload)?;
            if verb.is_empty()
                || !args.iter().all(Value::is_string)
                || from >= change_count
                || s.get("idx").and_then(Value::as_u64) != Some(idx as u64)
                || !matches!(kind, "primary" | "derived" | "cosmetic")
            {
                return Err(PlanRecordError::InvalidPayload);
            }
            if let Some(reason) = s.get("reason") {
                if !reason.is_string() {
                    return Err(PlanRecordError::InvalidPayload);
                }
            }
        }
        Ok(Self { data, id, binding })
    }
    pub fn data(&self) -> &Value {
        &self.data
    }
    pub fn id(&self) -> &PlanId {
        &self.id
    }
    pub fn binding(&self) -> &str {
        &self.binding
    }
}

/// Explicit trusted observations supplied by the caller. No implicit wall clock.
#[derive(Debug, Clone, Copy)]
pub struct TimeContext {
    pub now: u64,
    pub last_observed: Option<u64>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    Valid,
    Expired,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutDecision {
    InsertCandidate,
    ReuseExisting,
    RefreshCandidate,
}

#[derive(Debug, Clone)]
pub struct PlanRecord {
    created_at: u64,
    payload: CheckedPlanPayload,
}
impl PlanRecord {
    /// New candidates originate at explicit now; callers cannot silently backdate.
    pub fn new(payload: CheckedPlanPayload, time: TimeContext) -> Result<Self, PlanRecordError> {
        let result = Self {
            created_at: time.now,
            payload,
        };
        result.freshness(time)?;
        Ok(result)
    }
    pub fn created_at(&self) -> u64 {
        self.created_at
    }
    pub fn payload(&self) -> &CheckedPlanPayload {
        &self.payload
    }
    fn integrity_fields(&self) -> Value {
        json!({"v":1,"created_at":self.created_at,"binding":self.payload.binding,"payload":self.payload.data})
    }
    pub fn encode(&self) -> Result<Vec<u8>, PlanRecordError> {
        let mut fields = self.integrity_fields();
        let digest = sha256_hex(&stable_json(&fields)?);
        fields
            .as_object_mut()
            .expect("object")
            .insert("record_sha256".into(), Value::String(digest));
        serde_json::to_vec(&fields).map_err(|_| PlanRecordError::InvalidRecord)
    }
    pub fn decode(id: &PlanId, bytes: &[u8]) -> Result<Self, PlanRecordError> {
        // Reject duplicate keys recursively before interpreting any record fields.
        let mut de = serde_json::Deserializer::from_slice(bytes);
        let value = UniqueValue::deserialize(&mut de)
            .map_err(|_| PlanRecordError::InvalidRecord)?
            .0;
        de.end().map_err(|_| PlanRecordError::InvalidRecord)?;
        stable_json(&value)?;
        let obj = value.as_object().ok_or(PlanRecordError::InvalidRecord)?;
        if obj.len() != 5
            || !["v", "created_at", "binding", "payload", "record_sha256"]
                .iter()
                .all(|k| obj.contains_key(*k))
        {
            return Err(PlanRecordError::InvalidRecord);
        }
        if obj["v"].as_u64() != Some(1) {
            return Err(PlanRecordError::UnsupportedVersion);
        }
        let created_at = obj["created_at"]
            .as_u64()
            .ok_or(PlanRecordError::InvalidRecord)?;
        let binding = obj["binding"]
            .as_str()
            .filter(|s| lower_hex(s, 64))
            .ok_or(PlanRecordError::InvalidRecord)?;
        let checksum = obj["record_sha256"]
            .as_str()
            .filter(|s| lower_hex(s, 64))
            .ok_or(PlanRecordError::InvalidRecord)?;
        let mut fields = obj.clone();
        fields.remove("record_sha256");
        if sha256_hex(&stable_json(&Value::Object(fields))?) != checksum {
            return Err(PlanRecordError::IntegrityMismatch);
        }
        let payload = CheckedPlanPayload::validate_data(obj["payload"].clone())?;
        if payload.id != *id || payload.binding != binding {
            return Err(PlanRecordError::BindingMismatch);
        }
        Ok(Self {
            created_at,
            payload,
        })
    }
    pub fn freshness(&self, time: TimeContext) -> Result<Freshness, PlanRecordError> {
        if time.last_observed.is_some_and(|last| time.now < last) {
            return Err(PlanRecordError::ClockRollback);
        }
        let age = time
            .now
            .checked_sub(self.created_at)
            .ok_or(PlanRecordError::FutureTimestamp)?;
        Ok(if age >= PLAN_TTL_SECS {
            Freshness::Expired
        } else {
            Freshness::Valid
        })
    }
}

/// Classify only; never overwrites, refreshes or authorizes a stored plan.
/// Existing decode errors must propagate at the call site, not become `None`.
pub fn classify_put(
    existing: Option<&PlanRecord>,
    candidate: &PlanRecord,
    time: TimeContext,
) -> Result<PutDecision, PlanRecordError> {
    candidate.freshness(time)?;
    if candidate.created_at != time.now {
        return Err(PlanRecordError::CandidateTimeMismatch);
    }
    let Some(old) = existing else {
        return Ok(PutDecision::InsertCandidate);
    };
    let freshness = old.freshness(time)?;
    if old.payload.id != candidate.payload.id || old.payload.binding != candidate.payload.binding {
        return Err(PlanRecordError::AddressCollision);
    }
    if stable_json(&old.payload.data)? != stable_json(&candidate.payload.data)? {
        return Err(PlanRecordError::PayloadConflict);
    }
    Ok(match freshness {
        Freshness::Valid => PutDecision::ReuseExisting,
        Freshness::Expired => PutDecision::RefreshCandidate,
    })
}

// Separate storage/checksum domain: null is legal; floats are deliberately not.
fn stable_json(value: &Value) -> Result<Vec<u8>, PlanRecordError> {
    fn sorted(value: &Value) -> Result<Value, PlanRecordError> {
        Ok(match value {
            Value::Number(n) if !n.is_i64() && !n.is_u64() => {
                return Err(PlanRecordError::UnsupportedJson);
            }
            Value::Array(items) => {
                Value::Array(items.iter().map(sorted).collect::<Result<_, _>>()?)
            }
            Value::Object(obj) => {
                let mut keys: Vec<_> = obj.keys().collect();
                keys.sort();
                let mut out = Map::new();
                for k in keys {
                    out.insert(k.clone(), sorted(&obj[k])?);
                }
                Value::Object(out)
            }
            other => other.clone(),
        })
    }
    serde_json::to_vec(&sorted(value)?).map_err(|_| PlanRecordError::InvalidRecord)
}

struct UniqueValue(Value);
impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UniqueVisitor;
        impl<'de> Visitor<'de> for UniqueVisitor {
            type Value = UniqueValue;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("JSON without duplicate keys")
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Null))
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Bool(v)))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(UniqueValue(v.into()))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(UniqueValue(v.into()))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Err(E::custom("float outside record domain"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(UniqueValue(v.into()))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(UniqueValue(v.into()))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(v) = seq.next_element::<UniqueValue>()? {
                    out.push(v.0);
                }
                Ok(UniqueValue(Value::Array(out)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if out.contains_key(&key) {
                        return Err(de::Error::custom("duplicate key"));
                    }
                    let value = map.next_value::<UniqueValue>()?;
                    out.insert(key, value.0);
                }
                Ok(UniqueValue(Value::Object(out)))
            }
        }
        deserializer.deserialize_any(UniqueVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verified_identity_collision_branch_is_hard_error() {
        // Private synthetic identities exercise the infeasible 48-bit prefix collision.
        let p = CheckedPlanPayload {
            data: json!({}),
            id: PlanId::new("0123456789ab").unwrap(),
            binding: "a".repeat(64),
        };
        let old = PlanRecord {
            created_at: 10,
            payload: p.clone(),
        };
        let mut candidate = PlanRecord {
            created_at: 11,
            payload: p,
        };
        candidate.payload.binding = "b".repeat(64);
        assert_eq!(
            classify_put(
                Some(&old),
                &candidate,
                TimeContext {
                    now: 11,
                    last_observed: None
                }
            ),
            Err(PlanRecordError::AddressCollision)
        );
    }
}
