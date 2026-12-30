use super::{bytes, hand_out, status, SvDatabase, SV_INVALID_ARGUMENT, SV_NOT_FOUND, SV_OK};
use crate::kdbx::CompositeKey;
use crate::quick_unlock::{self, QuickUnlock, Stored, Ticket};
use crate::secret::wiping_the_stack;

pub struct SvQuickUnlock(Box<QuickUnlock>);

pub struct SvStoredQuickUnlock(Stored);

pub struct SvTicket(Ticket);

/// Whether a PIN is long enough, digits only and not a simple run.
///
/// # Safety
///
/// `pin` must be null or valid for reads of `pin_length` bytes.
#[no_mangle]
pub unsafe extern "C" fn sv_pin_acceptable(pin: *const u8, pin_length: usize) -> bool {
    bytes(pin, pin_length).is_some_and(quick_unlock::is_acceptable_pin)
}

/// Whether the password and key file are the ones the database was unlocked
/// with, without running its KDF. An empty password also counts as none, as
/// for an unlock; pass an empty key file for none.
///
/// # Safety
///
/// `database` must be a live handle; `password` and `key_file` must be null
/// or valid for reads of their lengths.
#[no_mangle]
pub unsafe extern "C" fn sv_database_has_credentials(
    database: *const SvDatabase,
    password: *const u8,
    password_length: usize,
    key_file: *const u8,
    key_file_length: usize,
) -> bool {
    let (Some(database), Some(password), Some(key_file)) = (
        database.as_ref(),
        bytes(password, password_length),
        bytes(key_file, key_file_length),
    ) else {
        return false;
    };
    let key_file = (!key_file.is_empty()).then_some(key_file);
    let opens = |password| {
        CompositeKey::new(password, key_file).is_ok_and(|key| database.database.has_key(&key))
    };
    wiping_the_stack(|| opens(Some(password)) || (password.is_empty() && opens(None)))
}

/// Derives a new PIN for the database, which does not change. Runs the KDF
/// twice: call it off the UI thread.
///
/// # Safety
///
/// `database` must be a live handle that no other thread modifies or frees
/// meanwhile; `pin` must be valid for reads of `pin_length` bytes; `out` must
/// be valid for one write. On success `*out` receives a handle for
/// `sv_database_enable_quick_unlock` or `sv_quick_unlock_free`.
#[no_mangle]
pub unsafe extern "C" fn sv_quick_unlock_derive(
    database: *const SvDatabase,
    pin: *const u8,
    pin_length: usize,
    hours: u32,
    out: *mut *mut SvQuickUnlock,
) -> i32 {
    let (Some(database), Some(pin), Some(out)) =
        (database.as_ref(), bytes(pin, pin_length), out.as_mut())
    else {
        return SV_INVALID_ARGUMENT;
    };
    *out = std::ptr::null_mut();
    wiping_the_stack(
        || match QuickUnlock::derive(&database.database, pin, hours) {
            Ok(quick_unlock) => {
                *out = Box::into_raw(Box::new(SvQuickUnlock(Box::new(quick_unlock))));
                SV_OK
            }
            Err(error) => status(error),
        },
    )
}

/// # Safety
///
/// `quick_unlock` must be null or a live handle from
/// `sv_quick_unlock_derive`.
#[no_mangle]
pub unsafe extern "C" fn sv_quick_unlock_free(quick_unlock: *mut SvQuickUnlock) {
    if !quick_unlock.is_null() {
        drop(Box::from_raw(quick_unlock));
    }
}

/// Copies the stored settings and what opens them out of an opened database;
/// the quick unlock is off until they are opened and used. `SV_NOT_FOUND`
/// when there are none. Fast: the KDF does not run.
///
/// # Safety
///
/// `database` must be a live handle; `out` must be valid for one write. On
/// success `*out` receives a handle for `sv_stored_quick_unlock_open` or
/// `sv_stored_quick_unlock_free`.
#[no_mangle]
pub unsafe extern "C" fn sv_database_stored_quick_unlock(
    database: *const SvDatabase,
    out: *mut *mut SvStoredQuickUnlock,
) -> i32 {
    let (Some(database), Some(out)) = (database.as_ref(), out.as_mut()) else {
        return SV_INVALID_ARGUMENT;
    };
    *out = std::ptr::null_mut();
    wiping_the_stack(|| match Stored::read(&database.database) {
        Some(stored) => {
            *out = Box::into_raw(Box::new(SvStoredQuickUnlock(stored)));
            SV_OK
        }
        None => SV_NOT_FOUND,
    })
}

/// # Safety
///
/// `stored` must be null or a live handle from
/// `sv_database_stored_quick_unlock`.
#[no_mangle]
pub unsafe extern "C" fn sv_stored_quick_unlock_free(stored: *mut SvStoredQuickUnlock) {
    if !stored.is_null() {
        drop(Box::from_raw(stored));
    }
}

/// Opens stored settings; `SV_NOT_FOUND` when they do not count here. The
/// caller then removes them with `sv_database_disable_quick_unlock`: sealed
/// with an earlier password or KDF, they may be a faster test for a guessed
/// password than the file. Runs the KDF: call it off the UI thread.
///
/// # Safety
///
/// `stored` must be a live handle no other thread uses; `out` must be valid
/// for one write. On success `*out` receives a handle for
/// `sv_database_use_quick_unlock` or `sv_quick_unlock_free`.
#[no_mangle]
pub unsafe extern "C" fn sv_stored_quick_unlock_open(
    stored: *const SvStoredQuickUnlock,
    out: *mut *mut SvQuickUnlock,
) -> i32 {
    let (Some(stored), Some(out)) = (stored.as_ref(), out.as_mut()) else {
        return SV_INVALID_ARGUMENT;
    };
    *out = std::ptr::null_mut();
    wiping_the_stack(|| match stored.0.open() {
        Ok(Some(quick_unlock)) => {
            *out = Box::into_raw(Box::new(SvQuickUnlock(Box::new(quick_unlock))));
            SV_OK
        }
        Ok(None) => SV_NOT_FOUND,
        Err(error) => status(error),
    })
}

/// Turns the quick unlock on as stored, without changing the database, and
/// consumes `quick_unlock`.
///
/// # Safety
///
/// `database` must be a live handle no other thread uses; `quick_unlock`
/// must be a live handle from `sv_stored_quick_unlock_open` for this
/// database.
#[no_mangle]
pub unsafe extern "C" fn sv_database_use_quick_unlock(
    database: *mut SvDatabase,
    quick_unlock: *mut SvQuickUnlock,
) -> i32 {
    if quick_unlock.is_null() {
        return SV_INVALID_ARGUMENT;
    }
    let quick_unlock = Box::from_raw(quick_unlock).0;
    let Some(database) = database.as_mut() else {
        return SV_INVALID_ARGUMENT;
    };
    database.quick_unlock = Some(quick_unlock);
    SV_OK
}

/// The time limit in hours, 0 while the quick unlock is off.
///
/// # Safety
///
/// `database` must be null or a live handle.
#[no_mangle]
pub unsafe extern "C" fn sv_database_quick_unlock_hours(database: *const SvDatabase) -> u32 {
    database
        .as_ref()
        .and_then(|database| database.quick_unlock.as_ref())
        .map_or(0, |quick_unlock| quick_unlock.hours())
}

/// Turns the quick unlock on or replaces its PIN, and consumes
/// `quick_unlock`. The change is in memory until the next save.
///
/// # Safety
///
/// `database` must be a live handle no other thread uses; `quick_unlock`
/// must be a live handle from `sv_quick_unlock_derive` for this database.
#[no_mangle]
pub unsafe extern "C" fn sv_database_enable_quick_unlock(
    database: *mut SvDatabase,
    quick_unlock: *mut SvQuickUnlock,
) -> i32 {
    if quick_unlock.is_null() {
        return SV_INVALID_ARGUMENT;
    }
    // The keys stay in the inner box, which is wiped where it lies.
    let quick_unlock = Box::from_raw(quick_unlock).0;
    let Some(database) = database.as_mut() else {
        return SV_INVALID_ARGUMENT;
    };
    match wiping_the_stack(|| quick_unlock.store(&mut database.database)) {
        Ok(()) => {
            database.quick_unlock = Some(quick_unlock);
            SV_OK
        }
        Err(error) => status(error),
    }
}

/// Changes the time limit; `SV_NOT_FOUND` while the quick unlock is off.
///
/// # Safety
///
/// `database` must be a live handle no other thread uses.
#[no_mangle]
pub unsafe extern "C" fn sv_database_set_quick_unlock_hours(
    database: *mut SvDatabase,
    hours: u32,
) -> i32 {
    let Some(database) = database.as_mut() else {
        return SV_INVALID_ARGUMENT;
    };
    let Some(quick_unlock) = database.quick_unlock.as_mut() else {
        return SV_NOT_FOUND;
    };
    let changed = quick_unlock
        .set_hours(hours)
        .and_then(|()| wiping_the_stack(|| quick_unlock.store(&mut database.database)));
    match changed {
        Ok(()) => SV_OK,
        Err(error) => status(error),
    }
}

/// Turns the quick unlock off and removes its settings, also those that were
/// not loaded or do not count here. `*changed` tells whether there were any.
///
/// # Safety
///
/// `database` must be a live handle no other thread uses; `changed` must be
/// valid for one write.
#[no_mangle]
pub unsafe extern "C" fn sv_database_disable_quick_unlock(
    database: *mut SvDatabase,
    changed: *mut bool,
) -> i32 {
    let (Some(database), Some(changed)) = (database.as_mut(), changed.as_mut()) else {
        return SV_INVALID_ARGUMENT;
    };
    database.quick_unlock = None;
    *changed = quick_unlock::remove(&mut database.database);
    SV_OK
}

/// Issues the ticket that reopens the database with its PIN after a lock;
/// `SV_NOT_FOUND` while the quick unlock is off.
///
/// # Safety
///
/// `database` must be a live handle; `out` must be valid for one write. On
/// success `*out` receives a handle for `sv_ticket_open` or
/// `sv_ticket_free`.
#[no_mangle]
pub unsafe extern "C" fn sv_ticket_issue(
    database: *const SvDatabase,
    out: *mut *mut SvTicket,
) -> i32 {
    let (Some(database), Some(out)) = (database.as_ref(), out.as_mut()) else {
        return SV_INVALID_ARGUMENT;
    };
    *out = std::ptr::null_mut();
    let Some(quick_unlock) = &database.quick_unlock else {
        return SV_NOT_FOUND;
    };
    wiping_the_stack(|| match Ticket::issue(&database.database, quick_unlock) {
        Ok(ticket) => {
            *out = Box::into_raw(Box::new(SvTicket(ticket)));
            SV_OK
        }
        Err(error) => status(error),
    })
}

/// Opens the database file with the PIN and consumes the ticket, whether
/// the PIN is right or not. Runs the KDF twice: call it off the UI thread.
///
/// # Safety
///
/// `ticket` must be a live handle from `sv_ticket_issue`; `data` and `pin`
/// must be valid for reads of their lengths; `out` must be valid for one
/// write.
#[no_mangle]
pub unsafe extern "C" fn sv_ticket_open(
    ticket: *mut SvTicket,
    data: *const u8,
    data_length: usize,
    pin: *const u8,
    pin_length: usize,
    out: *mut *mut SvDatabase,
) -> i32 {
    if ticket.is_null() {
        return SV_INVALID_ARGUMENT;
    }
    let ticket = Box::from_raw(ticket);
    let (Some(data), Some(pin), Some(out)) = (
        bytes(data, data_length),
        bytes(pin, pin_length),
        out.as_mut(),
    ) else {
        return SV_INVALID_ARGUMENT;
    };
    *out = std::ptr::null_mut();
    hand_out(out, || ticket.0.open(data, pin))
}

/// # Safety
///
/// `ticket` must be null or a live handle from `sv_ticket_issue`.
#[no_mangle]
pub unsafe extern "C" fn sv_ticket_free(ticket: *mut SvTicket) {
    if !ticket.is_null() {
        drop(Box::from_raw(ticket));
    }
}

#[cfg(test)]
mod tests {
    use super::super::database::{sv_database_create, sv_database_free, sv_database_save};
    use super::super::{SvBytes, SV_INVALID_CREDENTIALS, SV_KDF_STANDARD, SV_LIMIT_EXCEEDED};
    use super::*;
    use std::ptr::null_mut;

    const PIN: &[u8] = b"271828";

    #[test]
    fn a_locked_database_reopens_with_its_pin() {
        unsafe {
            let (mut database, mut file) = (null_mut(), SvBytes::EMPTY);
            let (password, name) = (b"made-up password", b"Test");
            assert_eq!(
                sv_database_create(
                    password.as_ptr(),
                    password.len(),
                    name.as_ptr(),
                    name.len(),
                    SV_KDF_STANDARD,
                    0,
                    &mut database,
                    &mut file,
                ),
                SV_OK
            );
            let mut ticket = null_mut();
            assert_eq!(sv_ticket_issue(database, &mut ticket), SV_NOT_FOUND);
            assert_eq!(sv_database_quick_unlock_hours(database), 0);

            let has = |password: &[u8], key_file: &[u8]| {
                sv_database_has_credentials(
                    database,
                    password.as_ptr(),
                    password.len(),
                    key_file.as_ptr(),
                    key_file.len(),
                )
            };
            assert!(has(password, b""));
            assert!(!has(b"made-up passwort", b""));
            assert!(!has(password, b"a key file"));
            assert!(!has(b"", b""));

            let mut quick_unlock = null_mut();
            assert_eq!(
                sv_quick_unlock_derive(database, b"123456".as_ptr(), 6, 6, &mut quick_unlock),
                SV_INVALID_CREDENTIALS
            );
            assert_eq!(
                sv_quick_unlock_derive(database, PIN.as_ptr(), PIN.len(), 6, &mut quick_unlock),
                SV_OK
            );
            assert_eq!(
                sv_database_enable_quick_unlock(database, quick_unlock),
                SV_OK
            );
            assert_eq!(
                sv_database_set_quick_unlock_hours(database, 24),
                SV_LIMIT_EXCEEDED
            );
            assert_eq!(sv_database_set_quick_unlock_hours(database, 3), SV_OK);
            assert_eq!(sv_database_quick_unlock_hours(database), 3);
            assert_eq!(sv_ticket_issue(database, &mut ticket), SV_OK);
            super::super::sv_bytes_free(file);
            let mut file = SvBytes::EMPTY;
            assert_eq!(sv_database_save(database, &mut file), SV_OK);
            sv_database_free(database);

            assert_eq!(
                sv_ticket_open(
                    ticket,
                    file.data,
                    file.length,
                    PIN.as_ptr(),
                    PIN.len(),
                    &mut database
                ),
                SV_OK
            );
            assert_eq!(sv_database_quick_unlock_hours(database), 0);
            let mut stored = null_mut();
            assert_eq!(
                sv_database_stored_quick_unlock(database, &mut stored),
                SV_OK
            );
            assert_eq!(
                sv_stored_quick_unlock_open(stored, &mut quick_unlock),
                SV_OK
            );
            sv_stored_quick_unlock_free(stored);
            assert_eq!(sv_database_use_quick_unlock(database, quick_unlock), SV_OK);
            assert_eq!(sv_database_quick_unlock_hours(database), 3);
            let mut changed = false;
            assert_eq!(
                sv_database_disable_quick_unlock(database, &mut changed),
                SV_OK
            );
            assert!(changed);
            assert_eq!(sv_ticket_issue(database, &mut ticket), SV_NOT_FOUND);
            sv_database_free(database);
            super::super::sv_bytes_free(file);
        }
    }
}
