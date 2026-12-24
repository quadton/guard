//! JSON helpers that serialise 64-bit Discord snowflakes as strings.
//!
//! JavaScript numbers are IEEE-754 doubles with 53 bits of integer precision,
//! which silently corrupts Discord ids (up to 60+ bits). Every id that crosses
//! the API boundary is therefore emitted as a string. Deserialisation accepts
//! both strings and integers so older data and hand-written payloads keep
//! working.

use std::fmt;

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};

struct IdVisitor;

impl<'de> Visitor<'de> for IdVisitor {
    type Value = i64;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a Discord id encoded as a string or an integer")
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<i64, E> {
        Ok(v)
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<i64, E> {
        i64::try_from(v).map_err(|_| E::custom("id is out of range"))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<i64, E> {
        v.trim()
            .parse::<i64>()
            .map_err(|_| E::custom("invalid id string"))
    }
}

pub fn serialize<S: Serializer>(value: &i64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&value.to_string())
}

pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<i64, D::Error> {
    deserializer.deserialize_any(IdVisitor)
}

/// `Option<i64>` variant: `#[serde(with = "guard_core::idstring::opt")]`.
pub mod opt {
    use super::*;

    pub fn serialize<S: Serializer>(value: &Option<i64>, serializer: S) -> Result<S::Ok, S::Error> {
        match value {
            Some(v) => serializer.serialize_some(&v.to_string()),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<i64>, D::Error> {
        struct OptVisitor;
        impl<'de> Visitor<'de> for OptVisitor {
            type Value = Option<i64>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an optional Discord id")
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }
            fn visit_some<D2: Deserializer<'de>>(self, d: D2) -> Result<Self::Value, D2::Error> {
                d.deserialize_any(super::IdVisitor).map(Some)
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(Some(v))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                i64::try_from(v)
                    .map(Some)
                    .map_err(|_| E::custom("id is out of range"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                let v = v.trim();
                if v.is_empty() {
                    return Ok(None);
                }
                v.parse::<i64>()
                    .map(Some)
                    .map_err(|_| E::custom("invalid id string"))
            }
        }
        deserializer.deserialize_option(OptVisitor)
    }
}

/// `Vec<i64>` variant: `#[serde(with = "guard_core::idstring::vec")]`.
pub mod vec {
    use super::*;

    #[derive(Deserialize)]
    struct Id(#[serde(deserialize_with = "super::deserialize")] i64);

    pub fn serialize<S: Serializer>(value: &Vec<i64>, serializer: S) -> Result<S::Ok, S::Error> {
        let out: Vec<String> = value.iter().map(|v| v.to_string()).collect();
        out.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<i64>, D::Error> {
        let raw = Vec::<Id>::deserialize(deserializer)?;
        Ok(raw.into_iter().map(|i| i.0).collect())
    }
}
