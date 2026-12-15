// SPDX-License-Identifier: GPL-3.0-only
//! Bounded .desktop metadata only. Exec, TryExec and DBus activation are never
//! evaluated, and their values are never used to infer filesystem ownership.

use anyhow::{bail, ensure, Result};
use std::collections::BTreeMap;

pub const MAX_DESKTOP_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopMetadata {
    pub display_name: Option<String>,
    pub hidden: bool,
    pub no_display: bool,
    pub flatpak_id: Option<String>,
    /// A literal absolute first executable only; never shell/env/wrapper
    /// evaluation, PATH lookup, or ownership of its containing directory.
    pub absolute_executable: Option<std::path::PathBuf>,
    /// Exact bare command token for reviewed system paths. Never searched in PATH.
    pub(crate) bare_executable: Option<String>,
    pub(crate) snap_instance: Option<String>,
    /// Display-only hint. A shortcut cannot authorize a Steam application root.
    pub(crate) steam_shortcut_app_id: Option<u32>,
}

pub fn parse_desktop_entry(text: &str) -> Result<DesktopMetadata> {
    ensure!(
        text.len() <= MAX_DESKTOP_BYTES,
        "desktop entry exceeds input limit"
    );
    ensure!(!text.contains('\0'), "desktop entry contains NUL");
    let mut in_desktop = false;
    let mut saw_desktop = false;
    let mut fields = BTreeMap::new();
    for (index, line) in text.lines().enumerate() {
        ensure!(index < 16384, "desktop entry exceeds line limit");
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            ensure!(line.ends_with(']'), "invalid desktop section");
            in_desktop = line == "[Desktop Entry]";
            if in_desktop {
                ensure!(!saw_desktop, "duplicate Desktop Entry section");
                saw_desktop = true;
            }
            continue;
        }
        if in_desktop {
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| anyhow::anyhow!("invalid desktop field"))?;
            let key = key.trim();
            // Only retain bounded metadata. Never interpret shell commands.
            if matches!(
                key,
                "Type"
                    | "Name"
                    | "Hidden"
                    | "NoDisplay"
                    | "X-Flatpak"
                    | "X-SnapInstanceName"
                    | "Exec"
            ) {
                ensure!(
                    fields.insert(key, value.trim()).is_none(),
                    "duplicate desktop field"
                );
            }
        }
    }
    ensure!(saw_desktop, "missing Desktop Entry section");
    let hidden = parse_boolean(fields.get("Hidden").copied())?;
    if !hidden {
        ensure!(
            fields.get("Type") == Some(&"Application"),
            "not an Application desktop entry"
        );
    }
    let display_name = fields
        .get("Name")
        .map(|name| decode_name(name))
        .transpose()?;
    let flatpak_id = fields
        .get("X-Flatpak")
        .map(|id| {
            crate::parsers::macos::validate_identifier(id)?;
            ensure!(
                id.split('.').count() >= 3,
                "Flatpak ID must contain a namespace"
            );
            Ok::<_, anyhow::Error>((*id).to_owned())
        })
        .transpose()?;
    let executable_token = fields
        .get("Exec")
        .and_then(|value| literal_executable_token(value));
    let bare_executable = executable_token
        .as_ref()
        .filter(|token| {
            !matches!(token.as_str(), "." | "..")
                && !launcher_wrapper(token)
                && token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
        .cloned();
    Ok(DesktopMetadata {
        display_name,
        hidden,
        no_display: parse_boolean(fields.get("NoDisplay").copied())?,
        flatpak_id,
        absolute_executable: executable_token
            .as_deref()
            .and_then(literal_absolute_executable),
        bare_executable,
        steam_shortcut_app_id: fields
            .get("Exec")
            .filter(|_| {
                !fields.contains_key("X-Flatpak") && !fields.contains_key("X-SnapInstanceName")
            })
            .and_then(|value| steam_shortcut_app_id(value)),
        snap_instance: fields
            .get("X-SnapInstanceName")
            .filter(|name| {
                !name.is_empty()
                    && name.len() <= 64
                    && name.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')
                    })
            })
            .map(|name| (*name).to_owned()),
    })
}

fn steam_shortcut_app_id(command: &str) -> Option<u32> {
    if command.len() > 256 || command.chars().any(|ch| ch.is_control() && ch != '\t') {
        return None;
    }
    let mut parts = command.split_ascii_whitespace();
    if !matches!(
        parts.next()?,
        "steam" | "/usr/bin/steam" | "/usr/games/steam"
    ) {
        return None;
    }
    let raw_uri = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let uri = raw_uri
        .strip_prefix('"')
        .and_then(|quoted| quoted.strip_suffix('"'))
        .unwrap_or(raw_uri);
    let id = uri
        .strip_prefix("steam://rungameid/")
        .or_else(|| uri.strip_prefix("steam://run/"))?;
    if !(1..=10).contains(&id.len()) {
        return None;
    }
    let numeric = id.parse::<u32>().ok()?;
    (numeric != 0 && numeric.to_string() == id).then_some(numeric)
}

fn literal_executable_token(value: &str) -> Option<String> {
    if value.len() > 16384 || value.chars().any(char::is_control) {
        return None;
    }
    let mut out = String::new();
    let mut chars = value.chars().peekable();
    let quoted = chars.peek() == Some(&'"');
    if quoted {
        chars.next();
    }
    let mut closed = !quoted;
    while let Some(ch) = chars.next() {
        if quoted && ch == '"' {
            closed = true;
            if chars.peek().is_some_and(|next| !next.is_whitespace()) {
                return None;
            }
            break;
        }
        if !quoted && ch.is_whitespace() {
            break;
        }
        // Refuse all expansion/escaping/wrappers rather than evaluating them.
        if matches!(ch, '\\' | '\'' | '%' | '$' | '`' | ';' | '|' | '&') {
            return None;
        }
        out.push(ch);
    }
    (closed && !out.is_empty() && out.len() <= 4096).then_some(out)
}

fn literal_absolute_executable(out: &str) -> Option<std::path::PathBuf> {
    if !out.starts_with('/') {
        return None;
    }
    let path = std::path::PathBuf::from(out);
    let basename = path.file_name()?.to_str()?;
    if launcher_wrapper(basename) {
        return None;
    }
    if out.split('/').any(|part| part == "." || part == "..") {
        return None;
    }
    Some(path)
}

fn launcher_wrapper(name: &str) -> bool {
    matches!(
        name,
        "env"
            | "sh"
            | "bash"
            | "dash"
            | "zsh"
            | "fish"
            | "flatpak"
            | "gtk-launch"
            | "snap"
            | "xdg-open"
            | "pkexec"
            | "sudo"
            | "systemd-run"
    )
}

fn parse_boolean(value: Option<&str>) -> Result<bool> {
    match value {
        None | Some("false") => Ok(false),
        Some("true") => Ok(true),
        _ => bail!("invalid desktop boolean"),
    }
}

fn decode_name(value: &str) -> Result<String> {
    ensure!(value.len() <= 4096, "desktop name exceeds limit");
    let mut out = String::new();
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('s') => out.push(' '),
                Some('\\') => out.push('\\'),
                // Control characters do not belong in discovery display names.
                _ => bail!("unsupported desktop name escape"),
            },
            c if c.is_control() => bail!("control character in desktop name"),
            c => out.push(c),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_text_is_never_executed_or_used_as_an_installation() {
        let parsed = parse_desktop_entry(include_str!("../../fixtures/sample.desktop")).unwrap();
        assert_eq!(parsed.display_name.as_deref(), Some("Fixture App"));
        assert!(!parsed.hidden);
        assert!(!parsed.no_display);
    }

    #[test]
    fn steam_shortcut_hint_requires_a_literal_launcher_and_one_exact_numeric_uri() -> Result<()> {
        for command in [
            "steam steam://rungameid/3241660",
            r#"/usr/games/steam "steam://run/3241660""#,
        ] {
            let entry = format!("[Desktop Entry]\nType=Application\nExec={command}\n");
            assert_eq!(
                parse_desktop_entry(&entry)?.steam_shortcut_app_id,
                Some(3241660)
            );
        }
        for command in [
            r#"sh -c "steam steam://rungameid/3241660""#,
            "env steam steam://rungameid/3241660",
            "steam steam://rungameid/3241660 %U",
            "steam steam://rungameid/3241660?arg=other",
            "steam steam://rungameid/0",
            "steam steam://rungameid/0480",
            "steam steam://rungameid/4294967296",
            "steam steam://rungameid/480/extra",
        ] {
            let entry = format!("[Desktop Entry]\nType=Application\nExec={command}\n");
            assert!(
                parse_desktop_entry(&entry)?.steam_shortcut_app_id.is_none(),
                "{command}"
            );
        }
        assert!(parse_desktop_entry("[Desktop Entry]\nType=Application\nX-Flatpak=org.fixture.Game\nExec=steam steam://rungameid/480\n")?.steam_shortcut_app_id.is_none());
        Ok(())
    }

    #[test]
    fn hidden_override_can_mask_a_system_entry() {
        assert!(
            parse_desktop_entry("[Desktop Entry]\nHidden=true\n")
                .unwrap()
                .hidden
        );
        assert!(parse_desktop_entry("[Desktop Entry]\nType=Link\n").is_err());
        assert!(
            parse_desktop_entry("[Desktop Entry]\nType=Application\nType=Application\n").is_err()
        );
        assert!(parse_desktop_entry(&"x".repeat(MAX_DESKTOP_BYTES + 1)).is_err());
    }
}
