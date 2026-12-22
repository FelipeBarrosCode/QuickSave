// SPDX-License-Identifier: GPL-3.0-only
// Adapted from quicksave-managed-api/native/quicksave-client/src/vault/macos.rs.
const SERVICE: &str = "com.quicksave.managed.recovery.v1";

use std::ptr;

use core_foundation::base::{kCFAllocatorNull, CFTypeRef};
use core_foundation::{
    base::{CFType, TCFType},
    boolean::CFBoolean,
    data::{CFData, CFDataCreateWithBytesNoCopy},
    dictionary::CFDictionary,
    string::CFString,
};
use security_framework_sys::{
    access_control::{
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly, SecAccessControlCreateWithFlags,
    },
    base::{
        errSecDuplicateItem as ERR_SEC_DUPLICATE_ITEM,
        errSecItemNotFound as ERR_SEC_ITEM_NOT_FOUND, errSecSuccess as ERR_SEC_SUCCESS,
    },
    item::{
        kSecAttrAccessControl, kSecAttrAccount, kSecAttrService, kSecAttrSynchronizable, kSecClass,
        kSecClassGenericPassword, kSecReturnData, kSecUseDataProtectionKeychain, kSecValueData,
    },
    keychain_item::{SecItemAdd, SecItemCopyMatching},
};

type MasterKey = zeroize::Zeroizing<[u8; 32]>;
use anyhow::Error;

fn attributes(slot: &str) -> Vec<(CFString, CFType)> {
    // SAFETY: These are immutable CFString constants owned by Security.framework.
    unsafe {
        vec![
            (
                CFString::wrap_under_get_rule(kSecClass),
                CFString::wrap_under_get_rule(kSecClassGenericPassword).into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrService),
                CFString::from(SERVICE).into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrAccount),
                CFString::from(slot).into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecUseDataProtectionKeychain),
                CFBoolean::from(true).into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrSynchronizable),
                CFBoolean::from(false).into_CFType(),
            ),
        ]
    }
}

pub(super) fn load(slot: &str) -> Result<Option<MasterKey>, Error> {
    let mut attrs = attributes(slot);
    // SAFETY: This is an immutable Security.framework CFString constant.
    attrs.push((
        unsafe { CFString::wrap_under_get_rule(kSecReturnData) },
        CFBoolean::from(true).into_CFType(),
    ));
    let query = CFDictionary::from_CFType_pairs(&attrs);
    let mut found: CFTypeRef = ptr::null();
    // SAFETY: `query` lives for the call and `found` is a writable out pointer. A non-null
    // result follows Core Foundation's Copy ownership rule.
    let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut found) };
    if status == ERR_SEC_ITEM_NOT_FOUND {
        return Ok(None);
    }
    if status != ERR_SEC_SUCCESS || found.is_null() {
        return Err(anyhow::anyhow!("Managed device vault unavailable"));
    }
    // SAFETY: Success returned a non-null, retained CF object. Check its type before reading.
    let data = unsafe { CFType::wrap_under_create_rule(found) }
        .downcast_into::<CFData>()
        .ok_or(anyhow::anyhow!("Managed device vault unavailable"))?;
    let bytes: &[u8; 32] = data
        .bytes()
        .try_into()
        .map_err(|_| anyhow::anyhow!("Managed device vault unavailable"))?;
    Ok(Some(MasterKey::new(*bytes)))
}

pub(super) fn create_if_missing(slot: &str, master: &[u8; 32]) -> Result<(), Error> {
    let mut attrs = attributes(slot);
    // SAFETY: The protection constant has process lifetime; null allocator uses the default,
    // and no CFError is requested. On success we take the returned Create reference.
    let control = unsafe {
        let control = SecAccessControlCreateWithFlags(
            ptr::null(),
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly.cast(),
            0,
            ptr::null_mut(),
        );
        if control.is_null() {
            return Err(anyhow::anyhow!("Managed device vault unavailable"));
        }
        (
            CFString::wrap_under_get_rule(kSecAttrAccessControl),
            CFType::wrap_under_create_rule(control.cast()),
        )
    };
    attrs.push(control);
    let bytes = master;
    {
        // SAFETY: The key's buffer outlives this synchronous SecItemAdd and all local CF
        // references to it. kCFAllocatorNull prevents CF from trying to free the borrowed bytes.
        let status = unsafe {
            let data = CFDataCreateWithBytesNoCopy(
                ptr::null(),
                bytes.as_ptr(),
                bytes.len() as _,
                kCFAllocatorNull,
            );
            if data.is_null() {
                return Err(anyhow::anyhow!("Managed device vault unavailable"));
            }
            let mut attrs = attrs;
            attrs.push((
                CFString::wrap_under_get_rule(kSecValueData),
                CFData::wrap_under_create_rule(data).into_CFType(),
            ));
            let query = CFDictionary::from_CFType_pairs(&attrs);
            SecItemAdd(query.as_concrete_TypeRef(), ptr::null_mut())
        };
        match status {
            // Only add. The common adapter reads back and confirms a duplicate is the same key.
            ERR_SEC_SUCCESS | ERR_SEC_DUPLICATE_ITEM => Ok(()),
            _ => Err(anyhow::anyhow!("Managed device vault unavailable")),
        }
    }
}
