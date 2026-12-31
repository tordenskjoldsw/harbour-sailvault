use super::quick_unlock::{device_secret, SvTicket};
use super::{
    bytes, hand_out, status, SvBytes, SvDatabase, SV_INVALID_ARGUMENT, SV_KEY_CHALLENGE_LENGTH,
    SV_KEY_RESPONSE_LENGTH, SV_OK,
};
use crate::kdbx::{Database, KeyParts, KeyRequest, CHALLENGE_LENGTH, RESPONSE_LENGTH};
use crate::secret::wiping_the_stack;

pub struct SvKeyRequest(KeyRequest);

const _: () = assert!(
    SV_KEY_CHALLENGE_LENGTH == CHALLENGE_LENGTH && SV_KEY_RESPONSE_LENGTH == RESPONSE_LENGTH
);

/// The challenges for one contact with the hardware key: for this device, for
/// the KDBX 4 file in `data`, unless it is empty, twice for a save if
/// `for_save`, and for this device again.
///
/// # Safety
///
/// `data` and `secret`, the device secret, must be null or valid for reads of
/// their lengths; `out` must be null or valid for one write. On success
/// `*out` receives a handle to release with `sv_key_request_free`.
#[no_mangle]
pub unsafe extern "C" fn sv_key_request_new(
    data: *const u8,
    data_length: usize,
    secret: *const u8,
    secret_length: usize,
    for_save: bool,
    out: *mut *mut SvKeyRequest,
) -> i32 {
    let Some(out) = out.as_mut() else {
        return SV_INVALID_ARGUMENT;
    };
    *out = std::ptr::null_mut();
    let (Some(data), Some(secret)) = (
        bytes(data, data_length),
        device_secret(secret, secret_length),
    ) else {
        return SV_INVALID_ARGUMENT;
    };
    match KeyRequest::new((!data.is_empty()).then_some(data), secret, for_save) {
        Ok(request) => {
            *out = Box::into_raw(Box::new(SvKeyRequest(request)));
            SV_OK
        }
        Err(error) => status(error),
    }
}

/// The number of challenges, 0 for null.
///
/// # Safety
///
/// `request` must be null or a live handle.
#[no_mangle]
pub unsafe extern "C" fn sv_key_request_length(request: *const SvKeyRequest) -> usize {
    request
        .as_ref()
        .map_or(0, |request| request.0.challenges().len())
}

/// Writes the padded challenge `index` to `out`.
///
/// # Safety
///
/// `request` must be null or a live handle; `out` must be null or valid for
/// writes of `SV_KEY_CHALLENGE_LENGTH` bytes.
#[no_mangle]
pub unsafe extern "C" fn sv_key_request_challenge(
    request: *const SvKeyRequest,
    index: usize,
    out: *mut u8,
) -> i32 {
    let (Some(request), Some(out)) = (
        request.as_ref(),
        out.cast::<[u8; CHALLENGE_LENGTH]>().as_mut(),
    ) else {
        return SV_INVALID_ARGUMENT;
    };
    let Some(challenge) = request.0.challenges().nth(index) else {
        return SV_INVALID_ARGUMENT;
    };
    *out = *challenge;
    SV_OK
}

/// Takes the key's answer to challenge `index`.
///
/// # Safety
///
/// `request` must be null or a live handle that no other thread uses;
/// `response` must be null or valid for reads of `SV_KEY_RESPONSE_LENGTH`
/// bytes.
#[no_mangle]
pub unsafe extern "C" fn sv_key_request_answer(
    request: *mut SvKeyRequest,
    index: usize,
    response: *const u8,
) -> i32 {
    let (Some(request), Some(response)) = (
        request.as_mut(),
        response.cast::<[u8; RESPONSE_LENGTH]>().as_ref(),
    ) else {
        return SV_INVALID_ARGUMENT;
    };
    match request.0.answer(index, response) {
        Ok(()) => SV_OK,
        Err(error) => status(error),
    }
}

/// Zeroizes the answers and releases the request.
///
/// # Safety
///
/// `request` must be null or a live handle from `sv_key_request_new`.
#[no_mangle]
pub unsafe extern "C" fn sv_key_request_free(request: *mut SvKeyRequest) {
    if !request.is_null() {
        drop(Box::from_raw(request));
    }
}

/// As `sv_database_open`, for a KDBX 4 file protected with a hardware key.
/// Runs the KDF: call it off the UI thread.
///
/// # Safety
///
/// As for `sv_database_open`; `request` must be null or a live handle that
/// no other thread changes meanwhile.
#[no_mangle]
pub unsafe extern "C" fn sv_database_open_with_key(
    data: *const u8,
    data_length: usize,
    password: *const u8,
    password_length: usize,
    has_password: bool,
    key_file: *const u8,
    key_file_length: usize,
    request: *const SvKeyRequest,
    out: *mut *mut SvDatabase,
) -> i32 {
    let Some(out) = out.as_mut() else {
        return SV_INVALID_ARGUMENT;
    };
    *out = std::ptr::null_mut();
    let (Some(data), Some(password), Some(key_file), Some(request)) = (
        bytes(data, data_length),
        bytes(password, password_length),
        bytes(key_file, key_file_length),
        request.as_ref(),
    ) else {
        return SV_INVALID_ARGUMENT;
    };
    hand_out(out, || {
        let parts = KeyParts::new(
            has_password.then_some(password),
            (!key_file.is_empty()).then_some(key_file),
        )?;
        Database::open_with_hardware_key(data, parts, &request.0)
    })
}

/// As `sv_database_open_like`, for a database with a hardware key and with
/// the request made for `data`.
///
/// # Safety
///
/// As for `sv_database_open_like`; `request` must be null or a live handle
/// that no other thread changes meanwhile.
#[no_mangle]
pub unsafe extern "C" fn sv_database_open_like_with_key(
    like: *const SvDatabase,
    data: *const u8,
    data_length: usize,
    request: *const SvKeyRequest,
    out: *mut *mut SvDatabase,
) -> i32 {
    let Some(out) = out.as_mut() else {
        return SV_INVALID_ARGUMENT;
    };
    *out = std::ptr::null_mut();
    let (Some(like), Some(data), Some(request)) =
        (like.as_ref(), bytes(data, data_length), request.as_ref())
    else {
        return SV_INVALID_ARGUMENT;
    };
    hand_out(out, || {
        like.database.open_like_with_hardware_key(data, &request.0)
    })
}

/// # Safety
///
/// `database` must be null or a live handle.
#[no_mangle]
pub unsafe extern "C" fn sv_database_uses_hardware_key(database: *const SvDatabase) -> bool {
    database
        .as_ref()
        .is_some_and(|database| database.database.uses_hardware_key())
}

/// As `sv_database_save`, for a database with a hardware key, with a request
/// made for a save, which it uses up. See `Database::save_with_hardware_key`
/// for what this cannot check.
///
/// # Safety
///
/// As for `sv_database_save`; `request` must be null or a live handle that no
/// other thread uses.
#[no_mangle]
pub unsafe extern "C" fn sv_database_save_with_key(
    database: *const SvDatabase,
    request: *mut SvKeyRequest,
    out: *mut SvBytes,
) -> i32 {
    let Some(out) = out.as_mut() else {
        return SV_INVALID_ARGUMENT;
    };
    *out = SvBytes::EMPTY;
    let (Some(database), Some(request)) = (database.as_ref(), request.as_mut()) else {
        return SV_INVALID_ARGUMENT;
    };
    match wiping_the_stack(|| database.database.save_with_hardware_key(&mut request.0)) {
        Ok(file) => {
            *out = SvBytes::new(file);
            SV_OK
        }
        Err(error) => status(error),
    }
}

/// Whether the ticket needs `sv_ticket_open_with_key`.
///
/// # Safety
///
/// `ticket` must be null or a live handle.
#[no_mangle]
pub unsafe extern "C" fn sv_ticket_uses_hardware_key(ticket: *const SvTicket) -> bool {
    matches!(ticket.as_ref(), Some(SvTicket::PinAndKey(_)))
}

/// Opens the database file with the PIN and the request made for it, and
/// consumes the ticket, whether they are right or not. Runs the KDF twice:
/// call it off the UI thread.
///
/// # Safety
///
/// As for `sv_ticket_open`; `request` must be null or a live handle that no
/// other thread changes meanwhile.
#[no_mangle]
pub unsafe extern "C" fn sv_ticket_open_with_key(
    ticket: *mut SvTicket,
    data: *const u8,
    data_length: usize,
    pin: *const u8,
    pin_length: usize,
    request: *const SvKeyRequest,
    out: *mut *mut SvDatabase,
) -> i32 {
    if ticket.is_null() {
        return SV_INVALID_ARGUMENT;
    }
    let ticket = Box::from_raw(ticket);
    let Some(out) = out.as_mut() else {
        return SV_INVALID_ARGUMENT;
    };
    *out = std::ptr::null_mut();
    let (Some(data), Some(pin), Some(request), SvTicket::PinAndKey(ticket)) = (
        bytes(data, data_length),
        bytes(pin, pin_length),
        request.as_ref(),
        &*ticket,
    ) else {
        return SV_INVALID_ARGUMENT;
    };
    hand_out(out, || ticket.open(data, pin, &request.0))
}
