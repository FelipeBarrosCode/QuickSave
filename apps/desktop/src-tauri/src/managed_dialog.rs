// SPDX-License-Identifier: GPL-3.0-only
//! AppKit only. Never route the recovery code through a webview, event, clipboard or subprocess.
use anyhow::{anyhow, ensure, Result};
use objc2::MainThreadMarker;
use objc2_app_kit::{NSAlert, NSAlertFirstButtonReturn, NSSecureTextField};
use objc2_foundation::{NSSize, NSString};
use zeroize::Zeroizing;

type Text = Zeroizing<String>;

pub fn prompt(app: tauri::AppHandle, code: Option<Text>) -> Result<Text> {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    app.run_on_main_thread(move || {
        let _ = tx.send(MainThreadMarker::new().and_then(|mtm| dialog(mtm, code)));
    })
    .map_err(|_| anyhow!("Native dialog unavailable"))?;
    rx.recv()?
        .ok_or_else(|| anyhow!("Managed key dialog canceled"))
}

fn dialog(mtm: MainThreadMarker, code: Option<Text>) -> Option<Text> {
    let enrolling = code.is_some();
    if let Some(code) = code {
        let alert = NSAlert::new(mtm);
        alert.setMessageText(&NSString::from_str(
            "Save your FastStore recovery code offline",
        ));
        let message=Zeroizing::new(format!("{}\n\nYou will need this exact code on a new device. Signing in cannot replace it. Keep it private. You must enter it again before setup.",code.as_str()));
        alert.setInformativeText(&NSString::from_str(&message));
        alert.addButtonWithTitle(&NSString::from_str("I saved it"));
        alert.addButtonWithTitle(&NSString::from_str("Cancel"));
        let response = alert.runModal();
        alert.setInformativeText(&NSString::from_str(""));
        if response != NSAlertFirstButtonReturn {
            return None;
        }
    }
    let alert = NSAlert::new(mtm);
    alert.setMessageText(&NSString::from_str(if enrolling {
        "Re-enter the code you saved"
    } else {
        "Recover your FastStore repository"
    }));
    alert.setInformativeText(&NSString::from_str(
        "Enter the full 47-character QS2- code. QuickSave checks it on this Mac only.",
    ));
    let field = NSSecureTextField::new(mtm);
    field.setFrameSize(NSSize::new(440., 26.));
    alert.setAccessoryView(Some(&field));
    alert.window().setInitialFirstResponder(Some(&field));
    alert.addButtonWithTitle(&NSString::from_str(if enrolling {
        "Create encrypted envelope"
    } else {
        "Recover on this Mac"
    }));
    alert.addButtonWithTitle(&NSString::from_str("Cancel"));
    let accepted = alert.runModal() == NSAlertFirstButtonReturn;
    let value = field.stringValue();
    field.setStringValue(&NSString::from_str(""));
    (accepted && value.length() == 47).then(|| Zeroizing::new(value.to_string()))
}

pub fn approve(app: tauri::AppHandle, scope: String, enroll: bool) -> Result<()> {
    use tauri::Manager;
    use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
    let window = app
        .get_webview_window("main")
        .ok_or_else(|| anyhow!("Missing main window"))?;
    let action = if enroll {
        "Confirm this exact repository was just provisioned, has never held backups and has no other writers. Create its first encrypted recovery envelope? If unsure, cancel."
    } else {
        "Use your original recovery code to unlock this repository? This does not replace the remote envelope."
    };
    ensure!(app.dialog().message(format!("{action}\n\n{scope}\n\nQuickSave will check the repository and save the key in this Mac’s device vault. Uploads remain disabled.")).parent(&window).title("QuickSave · FastStore staging").buttons(MessageDialogButtons::OkCancel).kind(MessageDialogKind::Warning).blocking_show(),"Canceled");
    Ok(())
}
