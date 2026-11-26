// SPDX-License-Identifier: GPL-3.0-only
//! Handle-only Windows adapter. Absolute paths are routing metadata, not opens.
use super::*;
use std::{
    fs::File,
    io::Read,
    mem::{size_of, zeroed},
    os::windows::io::AsRawHandle,
};
use windows_sys::Win32::{Foundation::ERROR_NO_MORE_FILES, Storage::FileSystem::*};

fn relative(selection: &WindowsSelectedBase, path: &Path) -> Result<Option<String>> {
    ensure!(
        selection.base.routing.is_prefix_of(&selection.routing),
        "path outside retained base"
    );
    let parts = path
        .components()
        .skip(selection.base.routing.components.len())
        .map(|part| part.as_os_str().to_str().context("non-UTF8 relative path"))
        .collect::<Result<Vec<_>>>()?;
    Ok((!parts.is_empty()).then(|| parts.join("/")))
}

fn directory(base: &ApprovedDiscoveryBase, relative: Option<&str>) -> Result<File> {
    match relative {
        Some(relative) => base.root.open_directory(relative),
        None => base.root.clone_root_directory_handle(),
    }
}

fn info<T>(file: &File, class: FILE_INFO_BY_HANDLE_CLASS) -> Result<T> {
    // SAFETY: caller uses the fixed native structure matching class; the output
    // buffer is initialized, aligned and lives through the synchronous call.
    let mut value: T = unsafe { zeroed() };
    ensure!(
        unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                class,
                (&mut value as *mut T).cast(),
                size_of::<T>() as u32,
            )
        } != 0,
        "native handle information failed: {}",
        std::io::Error::last_os_error()
    );
    Ok(value)
}

fn node(file: &File) -> Result<NativeNode> {
    let id: FILE_ID_INFO = info(file, FileIdInfo)?;
    let basic: FILE_BASIC_INFO = info(file, FileBasicInfo)?;
    let standard: FILE_STANDARD_INFO = info(file, FileStandardInfo)?;
    ensure!(
        basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "reparse metadata is forbidden"
    );
    ensure!(!standard.DeletePending, "metadata is pending deletion");
    let kind = if standard.Directory {
        NativeNodeKind::Directory
    } else {
        ensure!(
            standard.NumberOfLinks == 1,
            "hard-linked metadata is forbidden"
        );
        NativeNodeKind::RegularFile
    };
    ensure!(standard.EndOfFile >= 0, "invalid native file length");
    Ok(NativeNode {
        identity: NativeIdentity::Windows {
            volume_serial: id.VolumeSerialNumber,
            file_id: id.FileId.Identifier,
            kind,
        },
        byte_length: standard.EndOfFile as u64,
        executable: false,
        change_token: format!(
            "{}:{}:{}:{}",
            standard.EndOfFile, basic.LastWriteTime, basic.ChangeTime, basic.FileAttributes
        ),
    })
}

impl SoftwareBundleBackend for NativeApprovedBundleBackend {
    fn platform(&self) -> crate::profiles::Platform {
        crate::profiles::Platform::Windows
    }
    fn kind(&self) -> BackendKind {
        BackendKind::NativeApprovedBases
    }
    fn windows_installations(&mut self, maximum: usize) -> Result<Vec<WindowsInstallation>> {
        let inventory = self.windows_inventory(maximum)?;
        ensure!(
            !inventory.incomplete(),
            "Windows inventory is incomplete; use the diagnostic-bearing inventory API"
        );
        Ok(inventory.installations)
    }
    fn windows_inventory(&mut self, maximum: usize) -> Result<WindowsInventory> {
        for base in &self.bases {
            base.check_current()?;
        }
        // Unit tests must inject records rather than read the user's registry.
        #[cfg(not(test))]
        let result = super::super::windows_inventory::discover(maximum);
        #[cfg(test)]
        {
            let _ = maximum;
            anyhow::bail!("live registry inventory is disabled in unit tests")
        }
        #[cfg(not(test))]
        {
            for base in &self.bases {
                base.check_current()?;
            }
            result
        }
    }
    fn inspect_native(&mut self, path: &Path) -> Result<Option<NativeNode>> {
        let selection = self.select_windows(path)?;
        let rel = relative(&selection, path)?;
        let base = selection.base;
        let result = (|| {
            match directory(&base, rel.as_deref()) {
                Ok(file) => Ok(Some(node(&file)?)),
                Err(error) => {
                    let Some(rel) = rel.as_deref() else {
                        return Err(error);
                    };
                    // file_metadata opens for attributes only; no payload is read.
                    match base.root.file_metadata(rel) {
                        Ok(stamp) => {
                            let mut id = [0u8; 16];
                            id[..8].copy_from_slice(&stamp.file_id[0].to_le_bytes());
                            id[8..].copy_from_slice(&stamp.file_id[1].to_le_bytes());
                            Ok(Some(NativeNode {
                                identity: NativeIdentity::Windows {
                                    volume_serial: stamp.device,
                                    file_id: id,
                                    kind: NativeNodeKind::RegularFile,
                                },
                                byte_length: stamp.size,
                                executable: false,
                                change_token: format!("{stamp:?}"),
                            }))
                        }
                        Err(error) if is_missing(&error) => Ok(None),
                        Err(error) => Err(error),
                    }
                }
            }
        })();
        base.check_current()?;
        result
    }
    fn list_directory(&mut self, path: &Path, maximum: usize) -> Result<Option<DirectoryEntries>> {
        ensure!(maximum > 0 && maximum <= 4096, "invalid listing bound");
        ensure!(
            self.listing_allowed(path),
            "not an approved metadata listing source"
        );
        let selection = self.select_windows(path)?;
        let rel = relative(&selection, path)?;
        let base = selection.base;
        let result = (|| {
            let file = match directory(&base, rel.as_deref()) {
                Ok(file) => file,
                Err(error) if is_missing(&error) => return Ok(None),
                Err(error) => return Err(error),
            };
            let before = node(&file)?;
            let mut names = Vec::new();
            let mut truncated = false;
            // u64 backing gives native directory records their required alignment.
            let mut buffer = vec![0u64; 8192];
            'pages: loop {
                let ok = unsafe {
                    GetFileInformationByHandleEx(
                        file.as_raw_handle(),
                        FileFullDirectoryInfo,
                        buffer.as_mut_ptr().cast(),
                        (buffer.len() * 8) as u32,
                    )
                };
                if ok == 0 {
                    let error = std::io::Error::last_os_error();
                    if error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                        break;
                    }
                    return Err(error.into());
                }
                let mut offset = 0usize;
                loop {
                    let header = std::mem::offset_of!(FILE_FULL_DIR_INFO, FileName);
                    ensure!(
                        offset + size_of::<FILE_FULL_DIR_INFO>() <= buffer.len() * 8,
                        "invalid directory record"
                    );
                    let record = unsafe {
                        &*buffer
                            .as_ptr()
                            .cast::<u8>()
                            .add(offset)
                            .cast::<FILE_FULL_DIR_INFO>()
                    };
                    let bytes = record.FileNameLength as usize;
                    ensure!(
                        bytes.is_multiple_of(2)
                            && bytes <= 510
                            && offset + header + bytes <= buffer.len() * 8,
                        "invalid directory name length"
                    );
                    let wide =
                        unsafe { std::slice::from_raw_parts(record.FileName.as_ptr(), bytes / 2) };
                    let name = String::from_utf16(wide).context("invalid directory UTF16")?;
                    if name != "." && name != ".." {
                        validate_path(&path.join(&name))?;
                        ensure!(!name.contains(['/', '\\']), "invalid directory leaf");
                        if names.len() == maximum {
                            truncated = true;
                            break 'pages;
                        }
                        names.push(name);
                    }
                    let next = record.NextEntryOffset as usize;
                    if next == 0 {
                        break;
                    }
                    ensure!(
                        next >= header + bytes && next.is_multiple_of(8),
                        "invalid directory record offset"
                    );
                    offset = offset
                        .checked_add(next)
                        .context("directory offset overflow")?;
                }
            }
            ensure!(
                node(&file)? == before && node(&directory(&base, rel.as_deref())?)? == before,
                "directory changed during enumeration"
            );
            names.sort();
            Ok(Some(DirectoryEntries { names, truncated }))
        })();
        base.check_current()?;
        result
    }
    fn read_metadata(&mut self, path: &Path, maximum: usize) -> Result<Option<MetadataDocument>> {
        ensure!(
            maximum > 0 && maximum <= 1024 * 1024,
            "invalid metadata bound"
        );
        ensure!(
            self.metadata_allowed(path),
            "unsupported installation metadata document"
        );
        let selection = self.select_windows(path)?;
        let rel = relative(&selection, path)?.context("metadata must be below base")?;
        let base = selection.base;
        let result = (|| {
            let (mut file, stamp) = match base.root.read_file(&rel) {
                Ok(opened) => opened,
                Err(error) if is_missing(&error) => return Ok(None),
                Err(error) => return Err(error),
            };
            let before = node(&file)?;
            ensure!(
                before.identity.kind() == NativeNodeKind::RegularFile
                    && before.byte_length <= maximum as u64,
                "invalid metadata kind or size"
            );
            #[cfg(test)]
            if let Some(mut hook) = self.before_content_guard.take() {
                hook();
            }
            base.check_current()?;
            base.root.verify_file(&rel, &stamp)?;
            #[cfg(test)]
            {
                self.metadata_content_reads += 1;
            }
            let mut bytes = Vec::new();
            (&mut file)
                .take(maximum as u64 + 1)
                .read_to_end(&mut bytes)?;
            ensure!(
                bytes.len() as u64 == before.byte_length
                    && bytes.len() <= maximum
                    && node(&file)? == before,
                "metadata changed during read"
            );
            base.root.verify_file(&rel, &stamp)?;
            Ok(Some(MetadataDocument {
                bytes,
                native_identity: before.identity,
            }))
        })();
        base.check_current()?;
        result
    }
    fn require_discovered_steam_library(&mut self, library: &Path) -> Result<()> {
        validate_path(library)?;
        ensure!(!self.is_protected(library)?, "protected Steam library");
        let steamapps = library.join("steamapps");
        let base = self
            .bases
            .iter()
            .find(|base| base.path == library || base.path == steamapps)
            .context("external Steam library requires its own retained proof")?;
        base.check_current()?;
        ensure!(
            self.discovered_steam_libraries.len() < 64
                || self.discovered_steam_libraries.contains(library),
            "Steam library bound exceeded"
        );
        self.discovered_steam_libraries.insert(library.to_owned());
        Ok(())
    }
}

#[cfg(test)]
#[path = "windows_tests.rs"]
mod tests;
