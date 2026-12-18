// SPDX-License-Identifier: GPL-3.0-only
//! Repository-scoped, authenticated suggestions. Device identities and arbitrary
//! export subfolders stay local. Only anchored facts enter a later backup.
use noland_crypto::{unwrap_envelope, wrap_envelope, MasterKey};
use noland_state_core::{path_reconciliation::PortablePath, BundleManifest, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const LEARNED: &str = "confirmed_paths_v1";
pub const RENAMES: &str = "confirmed_names_v1";

#[derive(Serialize, Deserialize)]
pub struct Choice {
    pub device: u64,
    pub directory: [u64; 2],
    pub relative: String,
    pub portable: Option<PortablePath>,
    pub file_group: Option<String>,
}

pub fn scope(
    master: &MasterKey,
    app: &str,
    instance: &str,
    token: &str,
    role: &str,
    file: Option<&str>,
) -> Result<String> {
    let bytes = serde_json::to_vec(&("QuickSave/placement/v1", app, instance, token, role, file))?;
    Ok(blake3::keyed_hash(&master.0, &bytes).to_hex().to_string())
}

fn key(master: &MasterKey) -> [u8; 32] {
    blake3::derive_key("QuickSave encrypted restore choices v1", &master.0)
}

pub fn seal(master: &MasterKey, scope: &str, choice: &Choice) -> Result<String> {
    Ok(hex::encode(wrap_envelope(
        &key(master),
        scope.as_bytes(),
        &serde_json::to_vec(choice)?,
    )?))
}

pub fn load(master: &MasterKey, scope: &str, hints: &Value) -> Option<Choice> {
    let bytes = hex::decode(hints.get(scope)?.as_str().filter(|s| s.len() <= 32768)?).ok()?;
    let plain = unwrap_envelope(&key(master), scope.as_bytes(), &bytes).ok()?;
    serde_json::from_slice(&plain).ok()
}

impl crate::StateAgent {
    pub fn capture_placements(
        &self,
        manifest: &mut BundleManifest,
        master: &MasterKey,
    ) -> Result<()> {
        let hints = self.placement_cache.lock();
        let Some(hints) = hints.as_ref() else {
            return Ok(());
        };
        let layout = &manifest.environment["quicksave_native_root_layouts"];
        let Some(instance) = layout["software_instance_id"].as_str() else {
            return Ok(());
        };
        let mut learned = serde_json::Map::new();
        let mut groups = std::collections::BTreeSet::new();
        for root in layout["roots"].as_array().into_iter().flatten() {
            let (Some(token), Some(role)) = (root["logical_root"].as_str(), root["role"].as_str())
            else {
                continue;
            };
            if root["source_kind"] != "directory" || !matches!(role, "save" | "config" | "data") {
                continue;
            }
            let id = scope(
                master,
                manifest.app.app_id.as_str(),
                instance,
                token,
                role,
                None,
            )?;
            groups.insert(scope(
                master,
                manifest.app.app_id.as_str(),
                instance,
                token,
                "file",
                None,
            )?);
            if let Some(path) = load(master, &id, hints).and_then(|c| c.portable) {
                learned.insert(token.into(), serde_json::to_value(path)?);
            }
        }
        if !learned.is_empty() {
            manifest.environment[LEARNED] = Value::Object(learned);
        }
        // Propagate confirmed renames only on a complete capture of their
        // approved root. Lookup by opaque source key, never scan file lists.
        if manifest.environment["quicksave_native"]["coverage"] == "full_approved_scope" {
            let mut names = serde_json::Map::new();
            for id in hints
                .as_object()
                .into_iter()
                .flat_map(|h| h.keys())
                .take(128)
            {
                if let Some(choice) = load(master, id, hints) {
                    if choice.file_group.is_some_and(|g| groups.contains(&g)) {
                        names.insert(id.clone(), Value::String(choice.relative));
                    }
                }
            }
            if !names.is_empty() {
                manifest.environment[RENAMES] = Value::Object(names);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preferences_require_repository_and_exact_profile() {
        let master = MasterKey::generate();
        let id = scope(&master, "app", "one", "saves", "save", None).unwrap();
        let choice = Choice {
            device: 1,
            directory: [2, 3],
            relative: "Moved/Saves".into(),
            portable: None,
            file_group: None,
        };
        let stored = serde_json::json!({&id:seal(&master,&id,&choice).unwrap()});
        let reopened: Value =
            serde_json::from_slice(&serde_json::to_vec(&stored).unwrap()).unwrap();
        assert!(!stored.to_string().contains("Moved"));
        assert_eq!(
            load(&master, &id, &reopened).unwrap().relative,
            choice.relative
        );
        assert!(load(&MasterKey::generate(), &id, &reopened).is_none());
        let other = scope(&master, "app", "two", "saves", "save", None).unwrap();
        assert!(load(&master, &other, &serde_json::json!({&other:stored[&id]})).is_none());
    }
}
