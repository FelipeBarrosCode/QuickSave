// SPDX-License-Identifier: GPL-3.0-only
//! Avoid encoding each byte of an already serialized file receipt as a JSON
//! integer. Old numeric-array receipts remain readable without changing bytes.
use serde::{ser::SerializeMap, Deserialize, Deserializer, Serializer};
use std::collections::BTreeMap;

pub(super) fn serialize<S: Serializer>(
    completed: &BTreeMap<usize, Vec<u8>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let mut map = serializer.serialize_map(Some(completed.len()))?;
    for (index, bytes) in completed {
        let text = std::str::from_utf8(bytes).map_err(serde::ser::Error::custom)?;
        map.serialize_entry(index, text)?;
    }
    map.end()
}

pub(super) fn deserialize<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<usize, Vec<u8>>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Receipt {
        Text(String),
        Legacy(Vec<u8>),
    }
    let entries = BTreeMap::<usize, Receipt>::deserialize(deserializer)?;
    Ok(entries
        .into_iter()
        .map(|(index, receipt)| {
            (
                index,
                match receipt {
                    Receipt::Text(text) => text.into_bytes(),
                    Receipt::Legacy(bytes) => bytes,
                },
            )
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Serialize, Deserialize)]
    struct Fixture {
        #[serde(with = "super")]
        completed: BTreeMap<usize, Vec<u8>>,
    }

    #[test]
    fn exact_receipt_bytes_survive_legacy_read_and_compact_restart() {
        let bytes = br#"{"relative_path":"synthetic\"file","size":42}"#.to_vec();
        let legacy = serde_json::json!({"completed":{"0":bytes}});
        let old: Fixture = serde_json::from_value(legacy.clone()).unwrap();
        let compact = serde_json::to_vec(&old).unwrap();
        assert!(compact.len() < serde_json::to_vec(&legacy).unwrap().len());
        let restored: Fixture = serde_json::from_slice(&compact).unwrap();
        assert_eq!(restored.completed[&0], bytes);
        assert!(serde_json::from_str::<Fixture>(r#"{"completed":{"0":null}}"#).is_err());
    }
}
