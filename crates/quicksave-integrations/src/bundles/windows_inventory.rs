// SPDX-License-Identifier: GPL-3.0-only
//! Bounded Win32 uninstall inventory. Values are hints, never file capabilities.
//! No command strings (UninstallString/DisplayIcon) are interpreted or executed.
use super::{WindowsInstallation, WindowsInventory, WindowsProductIdentity};
use anyhow::{ensure, Context, Result};
use std::{path::PathBuf, ptr};
use windows_sys::Win32::{
    Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS},
    System::{
        ApplicationInstallationAndServicing::{
            MsiGetProductInfoExW, INSTALLPROPERTY_INSTALLLOCATION, INSTALLPROPERTY_PRODUCTSTATE,
            MSIINSTALLCONTEXT_MACHINE,
        },
        Registry::*,
    },
};

const PREFIXES: [&str; 2] = [
    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
    "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
];
const MAX_KEYS: usize = 8192;
const MAX_STRING_UNITS: usize = 4097;
struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}
fn open(parent: HKEY, name: &str) -> Result<Option<Key>> {
    let mut handle = ptr::null_mut();
    let status = unsafe {
        RegOpenKeyExW(
            parent,
            wide(name).as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut handle,
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    ensure!(status == ERROR_SUCCESS, "registry open failed ({status})");
    Ok(Some(Key(handle)))
}
fn decode_string(kind: u32, data: &[u16]) -> Result<Option<String>> {
    // Environment expansion could widen an approved scope. Do not expand it.
    ensure!(
        kind == REG_SZ,
        "unsupported registry string type; expansion is forbidden"
    );
    ensure!(
        !data.is_empty() && data.last() == Some(&0),
        "unterminated registry string"
    );
    let text = String::from_utf16(&data[..data.len() - 1]).context("invalid registry UTF16")?;
    ensure!(
        text.len() <= 4096 && !text.chars().any(char::is_control),
        "invalid registry string"
    );
    Ok(Some(text))
}
struct RegistryStringReader {
    data: Vec<u16>,
    display_name: Vec<u16>,
    install_location: Vec<u16>,
}

impl RegistryStringReader {
    fn new() -> Self {
        Self {
            data: vec![0; MAX_STRING_UNITS],
            display_name: wide("DisplayName"),
            install_location: wide("InstallLocation"),
        }
    }

    fn string(data: &mut [u16], key: &Key, name: &[u16]) -> Result<Option<String>> {
        let mut bytes = (data.len() * 2) as u32;
        let mut kind = 0;
        let status = unsafe {
            RegQueryValueExW(
                key.0,
                name.as_ptr(),
                ptr::null(),
                &mut kind,
                data.as_mut_ptr().cast(),
                &mut bytes,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        ensure!(
            status == ERROR_SUCCESS && bytes as usize <= data.len() * 2 && bytes.is_multiple_of(2),
            "registry value exceeds bound or could not be read ({status})"
        );
        decode_string(kind, &data[..bytes as usize / 2])
    }

    fn display_name(&mut self, key: &Key) -> Result<Option<String>> {
        Self::string(&mut self.data, key, &self.display_name)
    }

    fn install_location(&mut self, key: &Key) -> Result<Option<String>> {
        Self::string(&mut self.data, key, &self.install_location)
    }

    fn machine_msi_location(&mut self, product_code: &str) -> Option<String> {
        let product_code = wide(product_code);
        verified_msi_location(|property| {
            let property = match property {
                MsiProperty::State => INSTALLPROPERTY_PRODUCTSTATE,
                MsiProperty::InstallLocation => INSTALLPROPERTY_INSTALLLOCATION,
            };
            let mut units = self.data.len() as u32;
            self.data.fill(0xffff);
            // SAFETY: the inputs are NUL-terminated and the buffer has `units`
            // writable UTF-16 code units. Machine context requires a null SID.
            let status = unsafe {
                MsiGetProductInfoExW(
                    product_code.as_ptr(),
                    ptr::null(),
                    MSIINSTALLCONTEXT_MACHINE,
                    property,
                    self.data.as_mut_ptr(),
                    &mut units,
                )
            };
            decode_msi_property(status, units, &self.data)
        })
    }
}

fn is_windows_installer(status: u32, kind: u32, bytes: u32, data: [u8; 4]) -> bool {
    status == ERROR_SUCCESS && kind == REG_DWORD && bytes == 4 && u32::from_le_bytes(data) == 1
}

fn windows_installer(key: &Key) -> bool {
    let mut data = [0u8; 4];
    let mut bytes = data.len() as u32;
    let mut kind = 0;
    let status = unsafe {
        RegQueryValueExW(
            key.0,
            windows_sys::core::w!("WindowsInstaller"),
            ptr::null(),
            &mut kind,
            data.as_mut_ptr(),
            &mut bytes,
        )
    };
    is_windows_installer(status, kind, bytes, data)
}

fn exact_product_code(leaf: &str) -> bool {
    // MSI ProductCode uses a braced GUID with uppercase hex. Query that exact
    // registry leaf, not a normalized or otherwise inferred product code.
    leaf.len() == 38
        && leaf.bytes().enumerate().all(|(index, byte)| match index {
            0 => byte == b'{',
            37 => byte == b'}',
            9 | 14 | 19 | 24 => byte == b'-',
            _ => matches!(byte, b'0'..=b'9' | b'A'..=b'F'),
        })
}

fn location_or_machine_msi(
    hive: &str,
    leaf: &str,
    location: Result<Option<String>>,
    windows_installer: impl FnOnce() -> bool,
    msi_location: impl FnOnce(&str) -> Option<String>,
) -> Result<Option<String>> {
    // A malformed read is an error, not an absent value. Any nonempty value
    // (including one later rejected by path/scope/handle checks) wins outright.
    let location = location?;
    if location.as_ref().is_some_and(|path| !path.is_empty()) {
        return Ok(location);
    }
    if hive != "HKEY_LOCAL_MACHINE" || !exact_product_code(leaf) || !windows_installer() {
        return Ok(None);
    }
    Ok(msi_location(leaf))
}

fn decode_msi_property(status: u32, units: u32, data: &[u16]) -> Option<String> {
    if status != ERROR_SUCCESS {
        return None;
    }
    // Unlike registry byte counts, the MSI character count excludes the NUL.
    decode_string(REG_SZ, data.get(..=units as usize)?)
        .ok()
        .flatten()
}

enum MsiProperty {
    State,
    InstallLocation,
}

fn verified_msi_location(
    mut property: impl FnMut(MsiProperty) -> Option<String>,
) -> Option<String> {
    // MsiGetProductInfoExW reports "1" for advertised and "5" for installed.
    if property(MsiProperty::State)?.as_str() != "5" {
        return None;
    }
    property(MsiProperty::InstallLocation).filter(|path| !path.is_empty())
}

fn record_with_location<F>(
    hive: &str,
    prefix: &str,
    leaf: &str,
    display: Option<String>,
    location: F,
) -> Result<Option<WindowsInstallation>>
where
    F: FnOnce() -> Result<Option<String>>,
{
    let identity = WindowsProductIdentity::UninstallRegistry {
        hive: hive.to_owned(),
        key: format!("{prefix}\\{leaf}"),
    };
    identity.stable_key()?;
    let Some(display_name) = display.filter(|name| !name.trim().is_empty()) else {
        return Ok(None);
    };
    ensure!(
        display_name.len() <= 4096 && !display_name.chars().any(char::is_control),
        "invalid display name"
    );
    let installation_path = location()?
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .filter(|path| super::backend::validate_path(path).is_ok());
    Ok(Some(WindowsInstallation {
        identity,
        display_name,
        installation_path,
        executable_path: None,
        reviewed_mappings: Vec::new(),
    }))
}

#[cfg(test)]
fn record(
    hive: &str,
    prefix: &str,
    leaf: &str,
    display: Option<String>,
    location: Option<String>,
) -> Result<Option<WindowsInstallation>> {
    record_with_location(hive, prefix, leaf, display, || Ok(location))
}

// Fixed-size diagnostic counters keep failures bounded even when every key is bad.
fn retain(
    inventory: &mut WindowsInventory,
    candidate: Result<Option<WindowsInstallation>>,
    maximum: usize,
) -> bool {
    match candidate {
        Ok(Some(record)) if inventory.installations.len() < maximum => {
            inventory.installations.push(record)
        }
        Ok(Some(_)) => {
            inventory.truncated = true;
            return false;
        }
        Ok(None) => {}
        Err(_) => inventory.rejected_entries = inventory.rejected_entries.saturating_add(1),
    }
    true
}

pub(super) fn discover(maximum: usize) -> Result<WindowsInventory> {
    ensure!(
        maximum > 0 && maximum <= MAX_KEYS,
        "invalid Windows inventory bound"
    );
    let mut inventory = WindowsInventory {
        value_scratch_buffers: 1,
        ..WindowsInventory::default()
    };
    let mut strings = RegistryStringReader::new();
    let mut examined = 0;
    for (hive, handle) in [
        ("HKEY_CURRENT_USER", HKEY_CURRENT_USER),
        ("HKEY_LOCAL_MACHINE", HKEY_LOCAL_MACHINE),
    ] {
        for prefix in PREFIXES {
            let parent = match open(handle, prefix) {
                Ok(Some(parent)) => parent,
                Ok(None) => continue,
                Err(_) => {
                    inventory.unavailable_sources += 1;
                    continue;
                }
            };
            for index in 0..=MAX_KEYS as u32 {
                let mut name = [0u16; 256];
                let mut length = name.len() as u32;
                let status = unsafe {
                    RegEnumKeyExW(
                        parent.0,
                        index,
                        name.as_mut_ptr(),
                        &mut length,
                        ptr::null(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                    )
                };
                if status == ERROR_NO_MORE_ITEMS {
                    break;
                }
                if status != ERROR_SUCCESS || length >= name.len() as u32 {
                    inventory.unavailable_sources += 1;
                    break;
                }
                if examined == MAX_KEYS {
                    inventory.truncated = true;
                    return Ok(inventory);
                }
                examined += 1;
                inventory.examined_entries += 1;
                let candidate = (|| {
                    let leaf = String::from_utf16(&name[..length as usize])
                        .context("invalid registry key UTF16")?;
                    let child = open(parent.0, &leaf)?
                        .context("registry entry disappeared during inventory")?;
                    inventory.display_name_queries += 1;
                    let display = strings.display_name(&child)?;
                    record_with_location(hive, prefix, &leaf, display, || {
                        inventory.install_location_queries += 1;
                        location_or_machine_msi(
                            hive,
                            &leaf,
                            strings.install_location(&child),
                            || windows_installer(&child),
                            |product_code| strings.machine_msi_location(product_code),
                        )
                    })
                })();
                if !retain(&mut inventory, candidate, maximum) {
                    return Ok(inventory);
                }
            }
        }
    }
    inventory
        .installations
        .sort_by_cached_key(|record| record.identity.stable_key().unwrap_or_default());
    Ok(inventory)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn synthetic_registry_values_are_bounded_and_never_expanded() {
        assert_eq!(
            decode_string(REG_SZ, &wide("Example")).unwrap(),
            Some("Example".into())
        );
        assert!(decode_string(REG_EXPAND_SZ, &wide("%APPDATA%/Example")).is_err());
        assert!(decode_string(REG_SZ, &[65]).is_err());
        assert!(decode_string(REG_SZ, &[0xd800, 0]).is_err());
        assert!(decode_string(REG_SZ, &[65, 0, 66, 0]).is_err());
        assert!(decode_string(REG_SZ, &wide(&"a".repeat(4097))).is_err());
    }
    #[test]
    fn windows_installer_marker_requires_exact_bounded_dword() {
        use windows_sys::Win32::Foundation::ERROR_MORE_DATA;

        let one = 1u32.to_le_bytes();
        assert!(is_windows_installer(ERROR_SUCCESS, REG_DWORD, 4, one));
        for (status, kind, bytes, data) in [
            (ERROR_FILE_NOT_FOUND, REG_DWORD, 4, one),
            (ERROR_MORE_DATA, REG_DWORD, 8, one),
            (ERROR_SUCCESS, REG_DWORD, 2, one),
            (ERROR_SUCCESS, REG_DWORD, 8, one),
            (ERROR_SUCCESS, REG_DWORD, 4, 0u32.to_le_bytes()),
            (ERROR_SUCCESS, REG_DWORD, 4, 2u32.to_le_bytes()),
            (ERROR_SUCCESS, REG_DWORD_BIG_ENDIAN, 4, one),
            (ERROR_SUCCESS, REG_SZ, 4, one),
        ] {
            assert!(!is_windows_installer(status, kind, bytes, data));
        }
    }

    #[test]
    fn msi_fallback_only_uses_absent_or_empty_location_on_exact_machine_product() {
        const CODE: &str = "{A2345678-ABCD-1234-5678-ABCDEF123456}";
        const MACHINE: &str = "HKEY_LOCAL_MACHINE";
        let never_marker = || panic!("must not read WindowsInstaller");
        let never_msi = |_: &str| panic!("must not query MSI");
        for (hive, leaf) in [
            ("HKEY_CURRENT_USER", CODE),
            (MACHINE, "A2345678-ABCD-1234-5678-ABCDEF123456"),
            (MACHINE, "{G2345678-ABCD-1234-5678-ABCDEF123456}"),
            (MACHINE, "{A2345678-ABCD-1234-5678-ABCDEF123456}_suffix"),
        ] {
            assert_eq!(
                location_or_machine_msi(hive, leaf, Ok(None), never_marker, never_msi).unwrap(),
                None
            );
        }
        assert_eq!(
            location_or_machine_msi(MACHINE, CODE, Ok(None), || false, never_msi).unwrap(),
            None
        );
        for path in [r"C:\Apps\Stale", r"C:\Users\OutOfScope", r"..\Malformed"] {
            assert_eq!(
                location_or_machine_msi(
                    MACHINE,
                    CODE,
                    Ok(Some(path.into())),
                    never_marker,
                    never_msi,
                )
                .unwrap(),
                Some(path.into())
            );
        }
        assert!(location_or_machine_msi(
            MACHINE,
            CODE,
            decode_string(REG_EXPAND_SZ, &wide("%ProgramFiles%\\App")),
            never_marker,
            never_msi,
        )
        .is_err());

        let reported = r"C:\Apps\MsiProduct";
        for (prefix, location) in [(PREFIXES[0], None), (PREFIXES[1], Some(String::new()))] {
            let app = record_with_location(MACHINE, prefix, CODE, Some("Title".into()), || {
                location_or_machine_msi(
                    MACHINE,
                    CODE,
                    Ok(location),
                    || true,
                    |code| {
                        assert_eq!(code, CODE);
                        Some(reported.into())
                    },
                )
            })
            .unwrap()
            .unwrap();
            assert_eq!(app.installation_path, Some(PathBuf::from(reported)));
            let key = format!("{prefix}\\{CODE}").to_ascii_lowercase();
            assert_eq!(
                app.identity.stable_key().unwrap(),
                format!("windows-registry:{MACHINE}:{key}")
            );
            assert!(app.executable_path.is_none() && app.reviewed_mappings.is_empty());
        }
    }

    #[test]
    fn msi_requires_installed_state_and_bounded_exact_nonempty_folder() {
        use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_UNKNOWN_PRODUCT};

        let reported = r"C:\Apps\ExactFolder";
        let data = wide(reported);
        let units = data.len() as u32 - 1;
        assert_eq!(
            decode_msi_property(ERROR_SUCCESS, units, &data).as_deref(),
            Some(reported)
        );
        for status in [ERROR_MORE_DATA, ERROR_UNKNOWN_PRODUCT] {
            assert!(decode_msi_property(status, units, &data).is_none());
        }
        assert!(decode_msi_property(ERROR_SUCCESS, units + 1, &data).is_none());
        assert!(decode_msi_property(ERROR_SUCCESS, units - 1, &data).is_none());
        assert!(decode_msi_property(ERROR_SUCCESS, 1, &[0xd800, 0]).is_none());
        assert!(decode_msi_property(ERROR_SUCCESS, 3, &[65, 0, 66, 0]).is_none());

        for state in [None, Some("1"), Some("5 "), Some("05")] {
            assert!(verified_msi_location(|property| match property {
                MsiProperty::State => state.map(str::to_owned),
                MsiProperty::InstallLocation => panic!("only installed products provide a path"),
            })
            .is_none());
        }
        for (location, expected) in [
            (None, None),
            (Some(""), None),
            (Some(reported), Some(reported)),
        ] {
            assert_eq!(
                verified_msi_location(|property| match property {
                    MsiProperty::State => Some("5".into()),
                    MsiProperty::InstallLocation => location.map(str::to_owned),
                })
                .as_deref(),
                expected
            );
        }
    }

    #[test]
    fn display_name_gates_location_queries_and_reader_reuses_one_bounded_buffer() {
        use std::cell::Cell;

        let location_queries = Cell::new(0);
        let hidden = record_with_location("HKEY_CURRENT_USER", PREFIXES[0], "Hidden", None, || {
            location_queries.set(location_queries.get() + 1);
            Ok(Some("C:\\Apps\\Hidden".into()))
        })
        .unwrap();
        assert!(hidden.is_none());
        assert_eq!(location_queries.get(), 0);

        let visible = record_with_location(
            "HKEY_CURRENT_USER",
            PREFIXES[0],
            "Visible",
            Some("Visible".into()),
            || {
                location_queries.set(location_queries.get() + 1);
                Ok(Some("C:\\Apps\\Visible".into()))
            },
        )
        .unwrap();
        assert!(visible.is_some());
        assert_eq!(location_queries.get(), 1);

        let reader = RegistryStringReader::new();
        assert_eq!(reader.data.len(), MAX_STRING_UNITS);
        assert_eq!(reader.display_name, wide("DisplayName"));
        assert_eq!(reader.install_location, wide("InstallLocation"));
    }

    #[test]
    fn exact_registry_addresses_not_titles_own_installations() {
        let first = record(
            "HKEY_CURRENT_USER",
            PREFIXES[0],
            "ProductA",
            Some("Same title".into()),
            Some("C:\\Apps\\Example".into()),
        )
        .unwrap()
        .unwrap();
        let second = record(
            "HKEY_CURRENT_USER",
            PREFIXES[1],
            "ProductA",
            Some("Same title".into()),
            Some("%USERPROFILE%\\Example".into()),
        )
        .unwrap()
        .unwrap();
        assert_ne!(
            first.identity.stable_key().unwrap(),
            second.identity.stable_key().unwrap()
        );
        assert_eq!(
            first.installation_path,
            Some(PathBuf::from("C:\\Apps\\Example"))
        );
        assert!(second.installation_path.is_none());
        assert!(first.executable_path.is_none() && first.reviewed_mappings.is_empty());
        assert!(record(
            "HKEY_CURRENT_USER",
            PREFIXES[0],
            "Bad\\Nested",
            Some("Title".into()),
            None
        )
        .is_err());
        assert!(
            record("HKEY_CURRENT_USER", PREFIXES[0], "Hidden", None, None)
                .unwrap()
                .is_none()
        );
    }
    #[test]
    fn malformed_and_disappearing_records_do_not_discard_valid_records() {
        let mut inventory = WindowsInventory::default();
        let good = || {
            record(
                "HKEY_CURRENT_USER",
                PREFIXES[0],
                "Good",
                Some("Fixture".into()),
                Some("C:/Apps/Good".into()),
            )
        };
        assert!(retain(&mut inventory, good(), 2));
        assert!(retain(
            &mut inventory,
            Err(anyhow::anyhow!("synthetic disappearing entry")),
            2
        ));
        assert!(retain(
            &mut inventory,
            record(
                "HKEY_CURRENT_USER",
                PREFIXES[0],
                "Bad",
                Some(
                    "bad
value"
                        .into()
                ),
                None
            ),
            2
        ));
        assert!(retain(&mut inventory, good(), 2));
        assert_eq!(inventory.installations.len(), 2);
        assert_eq!(inventory.rejected_entries, 2);
        assert!(inventory.incomplete());
        assert!(!retain(&mut inventory, good(), 2));
        assert!(inventory.truncated);
        assert_eq!(inventory.installations.len(), 2);
    }
}
