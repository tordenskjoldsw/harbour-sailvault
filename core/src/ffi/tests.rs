use super::bitwarden::*;
use super::database::*;
use super::edit::*;
use super::password::*;
use super::read::*;
use super::strength::*;
use super::sync::*;
use super::*;
use std::collections::{BTreeMap, BTreeSet};

const FIXTURE: &[u8] = include_bytes!("../../tests/fixtures/kdbx4-aes-argon2d.kdbx");
const PASSWORD: &[u8] = b"sailvault-fixture";

unsafe fn open(password: &[u8]) -> (i32, *mut SvDatabase) {
    let mut database = std::ptr::null_mut();
    let status = sv_database_open(
        FIXTURE.as_ptr(),
        FIXTURE.len(),
        password.as_ptr(),
        password.len(),
        true,
        std::ptr::null(),
        0,
        &mut database,
    );
    (status, database)
}

unsafe fn take(string: SvString) -> String {
    let text = String::from_utf8(slice::from_raw_parts(string.data, string.length).to_vec());
    sv_string_free(string);
    text.unwrap()
}

unsafe fn list_text(list: *const SvList, index: usize, column: u32) -> String {
    let mut text = SvString::EMPTY;
    assert_eq!(sv_list_text(list, index, column, &mut text), SV_OK);
    take(text)
}

#[test]
fn opens_searches_and_reads_one_field_at_a_time() {
    unsafe {
        let (status, database) = open(PASSWORD);
        assert_eq!(status, SV_OK);

        let mut list = std::ptr::null_mut();
        let query = "alice";
        assert_eq!(
            sv_database_search(database, query.as_ptr(), query.len(), &mut list),
            SV_OK
        );
        assert_eq!(sv_list_length(list), 1);
        assert!(!sv_list_is_group(list, 0));
        assert_eq!(list_text(list, 0, 0), "Example login");
        assert_eq!(list_text(list, 0, 1), "alice@example.org");
        assert_eq!(list_text(list, 0, 2), "Root");
        let mut uuid = [0u8; UUID_LENGTH];
        assert_eq!(sv_list_uuid(list, 0, uuid.as_mut_ptr()), SV_OK);
        sv_list_free(list);

        let mut fields = std::ptr::null_mut();
        assert_eq!(
            sv_database_fields(database, uuid.as_ptr(), -1, &mut fields),
            SV_OK
        );
        let mut keys = Vec::new();
        for index in 0..sv_field_list_length(fields) {
            let mut key = SvString::EMPTY;
            assert_eq!(sv_field_list_key(fields, index, &mut key), SV_OK);
            keys.push((take(key), sv_field_list_is_protected(fields, index)));
        }
        sv_field_list_free(fields);
        assert!(keys.contains(&("Password".to_owned(), true)));
        assert!(keys.contains(&("UserName".to_owned(), false)));

        let mut value = SvString::EMPTY;
        let key = "Password";
        assert_eq!(
            sv_database_field_value(
                database,
                uuid.as_ptr(),
                -1,
                key.as_ptr(),
                key.len(),
                &mut value
            ),
            SV_OK
        );
        assert_eq!(take(value), "current-password-3");

        sv_database_free(database);
    }
}

#[test]
fn lists_groups_before_entries() {
    unsafe {
        let (_, database) = open(PASSWORD);
        let mut root = std::ptr::null_mut();
        assert_eq!(
            sv_database_group(database, std::ptr::null(), &mut root),
            SV_OK
        );
        let rows: Vec<(bool, String)> = (0..sv_list_length(root))
            .map(|i| (sv_list_is_group(root, i), list_text(root, i, 0)))
            .collect();
        assert_eq!(
            rows,
            [
                (true, "Banking".to_owned()),
                (true, "Recycle Bin".to_owned()),
                (false, "Example login".to_owned()),
                (false, "Special characters äöü 🔐".to_owned()),
            ]
        );
        let mut banking = [0u8; UUID_LENGTH];
        assert_eq!(sv_list_uuid(root, 0, banking.as_mut_ptr()), SV_OK);
        sv_list_free(root);

        let mut children = std::ptr::null_mut();
        assert_eq!(
            sv_database_group(database, banking.as_ptr(), &mut children),
            SV_OK
        );
        assert_eq!(sv_list_length(children), 1);
        assert_eq!(list_text(children, 0, 0), "Cards");
        sv_list_free(children);
        sv_database_free(database);
    }
}

#[test]
fn reports_errors_and_rejects_null_arguments() {
    unsafe {
        let (status, database) = open(b"wrong");
        assert_eq!(status, SV_INVALID_CREDENTIALS);
        assert!(database.is_null());

        let mut out = std::ptr::null_mut();
        assert_eq!(
            sv_database_open(
                std::ptr::null(),
                10,
                std::ptr::null(),
                0,
                true,
                std::ptr::null(),
                0,
                &mut out
            ),
            SV_INVALID_ARGUMENT
        );
        assert_eq!(
            sv_database_search(
                std::ptr::null(),
                std::ptr::null(),
                0,
                &mut std::ptr::null_mut()
            ),
            SV_INVALID_ARGUMENT
        );
        assert_eq!(sv_list_length(std::ptr::null()), 0);
        sv_database_free(std::ptr::null_mut());
        sv_list_free(std::ptr::null_mut());
        sv_string_free(SvString::EMPTY);
        sv_bytes_free(SvBytes {
            data: std::ptr::null_mut(),
            length: 0,
        });
    }
}

#[test]
fn updates_and_deletes_entries() {
    unsafe {
        let (status, database) = open(PASSWORD);
        assert_eq!(status, SV_OK);
        let mut list = std::ptr::null_mut();
        let query = "alice";
        assert_eq!(
            sv_database_search(database, query.as_ptr(), query.len(), &mut list),
            SV_OK
        );
        assert_eq!(sv_list_length(list), 1);
        let mut uuid = [0u8; UUID_LENGTH];
        assert_eq!(sv_list_uuid(list, 0, uuid.as_mut_ptr()), SV_OK);
        sv_list_free(list);

        let key = "Password";
        let value = "rotated";
        let field = SvField {
            key: key.as_ptr(),
            key_length: key.len(),
            value: value.as_ptr(),
            value_length: value.len(),
        };
        let mut changed = false;
        assert_eq!(
            sv_database_update_entry(database, uuid.as_ptr(), &field, 1, 0, &mut changed),
            SV_OK
        );
        assert!(changed);
        assert_eq!(
            sv_database_update_entry(database, uuid.as_ptr(), &field, 1, 0, &mut changed),
            SV_OK
        );
        assert!(!changed);
        let mut shown = SvString::EMPTY;
        assert_eq!(
            sv_database_field_value(
                database,
                uuid.as_ptr(),
                -1,
                key.as_ptr(),
                key.len(),
                &mut shown
            ),
            SV_OK
        );
        assert_eq!(take(shown), "rotated");

        let mut permanent = true;
        assert_eq!(
            sv_database_delete_is_permanent(database, uuid.as_ptr(), &mut permanent),
            SV_OK
        );
        assert!(!permanent);
        assert_eq!(
            sv_database_delete_item(database, uuid.as_ptr(), 0, &mut permanent),
            SV_OK
        );
        assert!(!permanent);
        assert_eq!(
            sv_database_delete_item(database, uuid.as_ptr(), 0, &mut permanent),
            SV_OK
        );
        assert!(permanent);
        assert_eq!(
            sv_database_delete_item(database, uuid.as_ptr(), 0, &mut permanent),
            SV_NOT_FOUND
        );

        let mut root = std::ptr::null_mut();
        assert_eq!(
            sv_database_group(database, std::ptr::null(), &mut root),
            SV_OK
        );
        assert!(sv_list_is_group(root, 0));
        let mut group = [0u8; UUID_LENGTH];
        assert_eq!(sv_list_uuid(root, 0, group.as_mut_ptr()), SV_OK);
        sv_list_free(root);
        assert_eq!(
            sv_database_delete_is_permanent(database, group.as_ptr(), &mut permanent),
            SV_OK
        );
        assert!(!permanent);
        assert_eq!(
            sv_database_delete_item(database, group.as_ptr(), 0, &mut permanent),
            SV_OK
        );
        assert!(!permanent);
        assert_eq!(
            sv_database_delete_is_permanent(database, group.as_ptr(), &mut permanent),
            SV_OK
        );
        assert!(permanent);
        sv_database_free(database);
    }
}

#[test]
fn lists_move_targets_and_moves_an_entry() {
    unsafe {
        let (status, database) = open(PASSWORD);
        assert_eq!(status, SV_OK);
        let mut groups = std::ptr::null_mut();
        assert_eq!(
            sv_database_groups(database, std::ptr::null(), &mut groups),
            SV_OK
        );
        let rows: Vec<(String, String)> = (0..sv_list_length(groups))
            .map(|index| (list_text(groups, index, 0), list_text(groups, index, 2)))
            .collect();
        assert_eq!(
            rows,
            [
                ("Root".to_owned(), String::new()),
                ("Banking".to_owned(), "Root".to_owned()),
                ("Cards".to_owned(), "Root / Banking".to_owned()),
            ]
        );
        let mut cards = [0u8; UUID_LENGTH];
        assert_eq!(sv_list_uuid(groups, 2, cards.as_mut_ptr()), SV_OK);
        sv_list_free(groups);

        let mut list = std::ptr::null_mut();
        let query = "alice";
        assert_eq!(
            sv_database_search(database, query.as_ptr(), query.len(), &mut list),
            SV_OK
        );
        let mut entry = [0u8; UUID_LENGTH];
        assert_eq!(sv_list_uuid(list, 0, entry.as_mut_ptr()), SV_OK);
        sv_list_free(list);

        let mut moved = false;
        assert_eq!(
            sv_database_move_entry(database, entry.as_ptr(), cards.as_ptr(), 0, &mut moved),
            SV_OK
        );
        assert!(moved);
        assert_eq!(
            sv_database_move_entry(database, entry.as_ptr(), cards.as_ptr(), 0, &mut moved),
            SV_OK
        );
        assert!(!moved);
        assert_eq!(
            sv_database_move_entry(database, cards.as_ptr(), cards.as_ptr(), 0, &mut moved),
            SV_NOT_FOUND
        );

        let name = "Mail";
        let mut mail = [0u8; UUID_LENGTH];
        assert_eq!(
            sv_database_add_group(
                database,
                std::ptr::null(),
                name.as_ptr(),
                name.len(),
                0,
                mail.as_mut_ptr()
            ),
            SV_OK
        );
        let mut inside = true;
        assert_eq!(
            sv_database_in_recycle_bin(database, mail.as_ptr(), &mut inside),
            SV_OK
        );
        assert!(!inside);
        let mut groups = std::ptr::null_mut();
        assert_eq!(
            sv_database_groups(database, std::ptr::null(), &mut groups),
            SV_OK
        );
        assert_eq!(list_text(groups, sv_list_length(groups) - 1, 0), "Mail");
        sv_list_free(groups);
        assert_eq!(
            sv_database_add_group(
                database,
                std::ptr::null(),
                name.as_ptr(),
                0,
                0,
                mail.as_mut_ptr()
            ),
            SV_INVALID_ARGUMENT
        );

        let mut content = std::ptr::null_mut();
        assert_eq!(
            sv_database_group(database, cards.as_ptr(), &mut content),
            SV_OK
        );
        let last = sv_list_length(content) - 1;
        let mut listed = [0u8; UUID_LENGTH];
        assert_eq!(sv_list_uuid(content, last, listed.as_mut_ptr()), SV_OK);
        assert_eq!(listed, entry);
        sv_list_free(content);
        sv_database_free(database);
    }
}

#[test]
fn imports_a_bitwarden_export_into_the_root_group() {
    const EXPORT: &[u8] = include_bytes!("../../tests/vectors/bitwarden_unencrypted.json");
    unsafe {
        let mut kind = -1;
        assert_eq!(
            sv_bitwarden_export_kind(EXPORT.as_ptr(), EXPORT.len(), &mut kind),
            SV_OK
        );
        assert_eq!(kind, SV_EXPORT_UNENCRYPTED);
        let not_json = b"{}";
        assert_eq!(
            sv_bitwarden_export_kind(not_json.as_ptr(), not_json.len(), &mut kind),
            SV_NOT_AN_EXPORT
        );

        let name = "Bitwarden import";
        let mut import = std::ptr::null_mut();
        assert_eq!(
            sv_bitwarden_read(
                EXPORT.as_ptr(),
                EXPORT.len(),
                std::ptr::null(),
                0,
                false,
                name.as_ptr(),
                name.len(),
                &mut import
            ),
            SV_OK
        );

        let (status, database) = open(PASSWORD);
        assert_eq!(status, SV_OK);
        let (mut added, mut updated) = (0, 0);
        assert_eq!(
            sv_database_import(database, import, 0, &mut added, &mut updated),
            SV_OK
        );
        assert_eq!((added, updated), (4, 0));
        assert_eq!(
            sv_database_import(database, import, 0, &mut added, &mut updated),
            SV_OK
        );
        assert_eq!((added, updated), (0, 0));
        sv_import_free(import);

        let mut groups = std::ptr::null_mut();
        assert_eq!(
            sv_database_groups(database, std::ptr::null(), &mut groups),
            SV_OK
        );
        let names: Vec<String> = (0..sv_list_length(groups))
            .map(|index| list_text(groups, index, 0))
            .collect();
        assert_eq!(
            names
                .iter()
                .filter(|name| *name == "Bitwarden import")
                .count(),
            1
        );
        sv_list_free(groups);
        sv_database_free(database);
    }
}

#[test]
fn reads_history_items_and_manages_the_recycle_bin() {
    unsafe {
        let (status, database) = open(PASSWORD);
        assert_eq!(status, SV_OK);
        let mut list = std::ptr::null_mut();
        let query = "alice";
        assert_eq!(
            sv_database_search(database, query.as_ptr(), query.len(), &mut list),
            SV_OK
        );
        let mut entry = [0u8; UUID_LENGTH];
        assert_eq!(sv_list_uuid(list, 0, entry.as_mut_ptr()), SV_OK);
        sv_list_free(list);

        let mut length = 0;
        assert_eq!(
            sv_database_history_length(database, entry.as_ptr(), &mut length),
            SV_OK
        );
        assert_eq!(length, 2);
        let key = "Password";
        let mut value = SvString::EMPTY;
        assert_eq!(
            sv_database_field_value(
                database,
                entry.as_ptr(),
                0,
                key.as_ptr(),
                key.len(),
                &mut value
            ),
            SV_OK
        );
        assert_eq!(take(value), "old-password-1");
        let (mut oldest, mut current) = (0, 0);
        assert_eq!(
            sv_database_modification_time(database, entry.as_ptr(), 0, &mut oldest),
            SV_OK
        );
        assert_eq!(
            sv_database_modification_time(database, entry.as_ptr(), -1, &mut current),
            SV_OK
        );
        assert!(oldest < current);
        assert_eq!(
            sv_database_modification_time(database, entry.as_ptr(), 2, &mut oldest),
            SV_NOT_FOUND
        );

        let mut bin = [0u8; UUID_LENGTH];
        assert_eq!(sv_database_recycle_bin(database, bin.as_mut_ptr()), SV_OK);
        let mut permanent = true;
        assert_eq!(
            sv_database_delete_item(database, entry.as_ptr(), 0, &mut permanent),
            SV_OK
        );
        assert_eq!(sv_database_restore(database, entry.as_ptr(), 0), SV_OK);
        assert_eq!(
            sv_database_restore(database, entry.as_ptr(), 0),
            SV_INVALID_ARGUMENT
        );
        let mut changed = false;
        assert_eq!(
            sv_database_empty_recycle_bin(database, 0, &mut changed),
            SV_OK
        );
        assert!(changed);
        let mut content = std::ptr::null_mut();
        assert_eq!(
            sv_database_group(database, bin.as_ptr(), &mut content),
            SV_OK
        );
        assert_eq!(sv_list_length(content), 0);
        sv_list_free(content);
        sv_database_free(database);
    }
}

#[test]
fn creates_a_database_that_opens_with_its_password() {
    unsafe {
        let name = "Passwords";
        let mut database = std::ptr::null_mut();
        let mut file = SvBytes {
            data: std::ptr::null_mut(),
            length: 0,
        };
        assert_eq!(
            sv_database_create(
                PASSWORD.as_ptr(),
                0,
                name.as_ptr(),
                name.len(),
                SV_KDF_STANDARD,
                0,
                &mut database,
                &mut file
            ),
            SV_INVALID_ARGUMENT
        );
        assert_eq!(
            sv_database_create(
                PASSWORD.as_ptr(),
                PASSWORD.len(),
                name.as_ptr(),
                name.len(),
                SV_KDF_STANDARD,
                0,
                &mut database,
                &mut file
            ),
            SV_OK
        );
        let mut reopened = std::ptr::null_mut();
        assert_eq!(
            sv_database_open(
                file.data,
                file.length,
                PASSWORD.as_ptr(),
                PASSWORD.len(),
                true,
                std::ptr::null(),
                0,
                &mut reopened
            ),
            SV_OK
        );
        let mut root = std::ptr::null_mut();
        assert_eq!(
            sv_database_group(database, std::ptr::null(), &mut root),
            SV_OK
        );
        assert_eq!(sv_list_length(root), 0);
        sv_list_free(root);
        sv_bytes_free(file);
        sv_database_free(reopened);
        sv_database_free(database);
    }
}

#[test]
fn generates_passwords_from_the_requested_classes() {
    unsafe {
        let mut password = SvString::EMPTY;
        assert_eq!(
            sv_generate_password(16, SV_CLASS_UPPER | SV_CLASS_DIGITS, &mut password),
            SV_OK
        );
        let text = take(password);
        assert_eq!(text.len(), 16);
        assert!(text
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()));
        let mut rejected = SvString::EMPTY;
        assert_eq!(
            sv_generate_password(16, 0, &mut rejected),
            SV_INVALID_ARGUMENT
        );
        assert_eq!(
            sv_generate_password(16, SV_CLASS_LOWER, std::ptr::null_mut()),
            SV_INVALID_ARGUMENT
        );
    }
}

#[test]
fn adds_an_entry_and_saves_a_file_that_opens_again() {
    unsafe {
        let (status, database) = open(PASSWORD);
        assert_eq!(status, SV_OK);
        let mut root = std::ptr::null_mut();
        assert_eq!(
            sv_database_group(database, std::ptr::null(), &mut root),
            SV_OK
        );
        sv_list_free(root);
        let group_uuid = (*database).database.root_group().unwrap().uuid().unwrap();

        let field = |key: &'static str, value: &'static str| SvField {
            key: key.as_ptr(),
            key_length: key.len(),
            value: value.as_ptr(),
            value_length: value.len(),
        };
        let fields = [field("Title", "Via FFI"), field("Password", "ffi-secret")];
        let mut uuid = [0u8; UUID_LENGTH];
        assert_eq!(
            sv_database_add_entry(
                database,
                group_uuid.as_ptr(),
                fields.as_ptr(),
                fields.len(),
                1_767_261_600,
                uuid.as_mut_ptr()
            ),
            SV_OK
        );
        assert_eq!(
            sv_database_add_entry(
                database,
                [0xEE; UUID_LENGTH].as_ptr(),
                fields.as_ptr(),
                fields.len(),
                0,
                uuid.as_mut_ptr()
            ),
            SV_NOT_FOUND
        );

        let mut file = SvBytes {
            data: std::ptr::null_mut(),
            length: 0,
        };
        assert_eq!(sv_database_save(database, &mut file), SV_OK);
        let saved = slice::from_raw_parts(file.data, file.length).to_vec();
        sv_bytes_free(file);
        sv_database_free(database);

        let mut reopened = std::ptr::null_mut();
        assert_eq!(
            sv_database_open(
                saved.as_ptr(),
                saved.len(),
                PASSWORD.as_ptr(),
                PASSWORD.len(),
                true,
                std::ptr::null(),
                0,
                &mut reopened
            ),
            SV_OK
        );
        let mut value = SvString::EMPTY;
        let key = "Password";
        assert_eq!(
            sv_database_field_value(
                reopened,
                uuid.as_ptr(),
                -1,
                key.as_ptr(),
                key.len(),
                &mut value
            ),
            SV_OK
        );
        assert_eq!(take(value), "ffi-secret");
        sv_database_free(reopened);
    }
}

#[test]
fn renames_and_moves_groups() {
    unsafe {
        let (_, database) = open(PASSWORD);
        let add = |name: &str| {
            let mut uuid = [0u8; UUID_LENGTH];
            let status = sv_database_add_group(
                database,
                std::ptr::null(),
                name.as_ptr(),
                name.len(),
                0,
                uuid.as_mut_ptr(),
            );
            assert_eq!(status, SV_OK);
            uuid
        };
        let parent = add("Parent");
        let child = add("Child");

        let mut changed = false;
        let renamed = "Renamed";
        for expected in [true, false] {
            assert_eq!(
                sv_database_rename_group(
                    database,
                    child.as_ptr(),
                    renamed.as_ptr(),
                    renamed.len(),
                    0,
                    &mut changed
                ),
                SV_OK
            );
            assert_eq!(changed, expected);
        }

        let mut moved = false;
        for expected in [true, false] {
            assert_eq!(
                sv_database_move_group(database, child.as_ptr(), parent.as_ptr(), 0, &mut moved),
                SV_OK
            );
            assert_eq!(moved, expected);
        }
        assert_eq!(
            sv_database_move_group(database, parent.as_ptr(), child.as_ptr(), 0, &mut moved),
            SV_INVALID_ARGUMENT
        );
        assert!(!moved);

        let mut list = std::ptr::null_mut();
        assert_eq!(
            sv_database_group(database, parent.as_ptr(), &mut list),
            SV_OK
        );
        assert_eq!(sv_list_length(list), 1);
        assert!(sv_list_is_group(list, 0));
        assert_eq!(list_text(list, 0, SV_COLUMN_TITLE), "Renamed");
        sv_list_free(list);
        sv_database_free(database);
    }
}

#[test]
fn kdbx3_files_open_and_save_as_kdbx4_with_argon2id() {
    const KDBX31: &[u8] = include_bytes!("../../tests/fixtures/kdbx31-aeskdf.kdbx");
    unsafe {
        let (mut major, mut minor) = (0u16, 0u16);
        assert_eq!(
            sv_kdbx_version(KDBX31.as_ptr(), 12, &mut major, &mut minor),
            SV_OK
        );
        assert_eq!((major, minor), (3, 1));
        assert_eq!(
            sv_kdbx_version(b"not kdbx".as_ptr(), 8, &mut major, &mut minor),
            SV_NOT_KDBX
        );

        let mut database = std::ptr::null_mut();
        let status = sv_database_open(
            KDBX31.as_ptr(),
            KDBX31.len(),
            PASSWORD.as_ptr(),
            PASSWORD.len(),
            true,
            std::ptr::null(),
            0,
            &mut database,
        );
        assert_eq!(status, SV_OK);
        let mut from_kdbx3 = false;
        assert_eq!(sv_database_from_kdbx3(database, &mut from_kdbx3), SV_OK);
        assert!(from_kdbx3);
        assert_eq!(sv_database_set_kdf_level(database, 3), SV_INVALID_ARGUMENT);
        assert_eq!(sv_database_set_kdf_level(database, SV_KDF_STANDARD), SV_OK);

        let mut file = SvBytes::EMPTY;
        assert_eq!(sv_database_save(database, &mut file), SV_OK);
        let saved = std::slice::from_raw_parts(file.data, file.length);
        assert_eq!(
            sv_kdbx_version(saved.as_ptr(), saved.len(), &mut major, &mut minor),
            SV_OK
        );
        assert_eq!((major, minor), (4, 0));
        sv_bytes_free(file);
        sv_database_free(database);
    }
}

fn identifier(text: &str) -> &str {
    let end = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(text.len());
    &text[..end]
}

fn number(text: &str) -> i64 {
    let digits: String = text
        .trim_start()
        .chars()
        .take_while(|c| *c == '-' || c.is_ascii_digit())
        .collect();
    digits.parse().unwrap()
}

/// `SV_NAME = value` in the header's enums.
fn header_constants(header: &str) -> BTreeMap<String, i64> {
    header
        .match_indices("SV_")
        .filter_map(|(start, _)| {
            let name = identifier(&header[start..]);
            let value = header[start + name.len()..]
                .trim_start()
                .strip_prefix('=')?;
            Some((name.to_owned(), number(value)))
        })
        .collect()
}

/// `pub const SV_NAME: type = value;` in the Rust sources.
fn rust_constants(rust: &str) -> BTreeMap<String, i64> {
    rust.match_indices("pub const SV_")
        .filter_map(|(start, _)| {
            let declaration = &rust[start + "pub const ".len()..];
            let (_, value) = declaration.split_once('=')?;
            Some((identifier(declaration).to_owned(), number(value)))
        })
        .collect()
}

/// Names of `sv_` functions declared or defined right after one of
/// `preceding`.
fn functions(source: &str, preceding: &[&str]) -> BTreeSet<String> {
    source
        .match_indices("sv_")
        .filter_map(|(start, _)| {
            let name = identifier(&source[start..]);
            let declared = preceding.iter().any(|p| source[..start].ends_with(p))
                && source[start + name.len()..].starts_with('(');
            declared.then(|| name.to_owned())
        })
        .collect()
}

#[test]
fn an_excluded_entry_moves_to_the_reports_excluded_list() {
    unsafe fn report_of(database: *mut SvDatabase) -> *mut SvPasswordReport {
        let mut report = std::ptr::null_mut();
        assert_eq!(
            sv_database_password_report(
                database,
                Some(one_bit_per_byte),
                None,
                std::ptr::null_mut(),
                &mut report
            ),
            SV_OK
        );
        report
    }

    unsafe {
        let (status, database) = open(PASSWORD);
        assert_eq!(status, SV_OK);
        let report = report_of(database);
        assert_eq!(sv_password_report_excluded_length(report), 0);
        let mut weakest = [0u8; UUID_LENGTH];
        assert_eq!(
            sv_password_report_uuid(report, 0, weakest.as_mut_ptr()),
            SV_OK
        );
        sv_password_report_free(report);

        let mut changed = false;
        assert_eq!(
            sv_database_set_excluded_from_reports(
                database,
                weakest.as_ptr(),
                true,
                0,
                &mut changed
            ),
            SV_OK
        );
        assert!(changed);
        assert_eq!(
            sv_database_set_excluded_from_reports(
                database,
                weakest.as_ptr(),
                true,
                0,
                &mut changed
            ),
            SV_OK
        );
        assert!(!changed);
        assert_eq!(
            sv_database_set_excluded_from_reports(
                database,
                [0x77u8; UUID_LENGTH].as_ptr(),
                true,
                0,
                &mut changed
            ),
            SV_NOT_FOUND
        );
        assert_eq!(
            sv_database_set_excluded_from_reports(
                database,
                std::ptr::null(),
                true,
                0,
                &mut changed
            ),
            SV_INVALID_ARGUMENT
        );

        let report = report_of(database);
        assert_eq!(sv_password_report_excluded_length(report), 1);
        let mut excluded = [0u8; UUID_LENGTH];
        assert_eq!(
            sv_password_report_excluded_uuid(report, 0, excluded.as_mut_ptr()),
            SV_OK
        );
        assert_eq!(excluded, weakest);
        let mut title = SvString::EMPTY;
        assert_eq!(
            sv_password_report_excluded_text(report, 0, SV_COLUMN_TITLE, &mut title),
            SV_OK
        );
        assert!(!take(title).is_empty());
        assert_eq!(
            sv_password_report_excluded_uuid(report, 1, excluded.as_mut_ptr()),
            SV_NOT_FOUND
        );
        for index in 0..sv_password_report_length(report) {
            let mut listed = [0u8; UUID_LENGTH];
            assert_eq!(
                sv_password_report_uuid(report, index, listed.as_mut_ptr()),
                SV_OK
            );
            assert_ne!(listed, weakest);
        }
        sv_password_report_free(report);
        sv_database_free(database);
    }
}

#[test]
fn header_and_rust_declare_the_same_constants_and_functions() {
    let header = include_str!("../../include/sailvault_core.h");
    let rust = [
        include_str!("mod.rs"),
        include_str!("bitwarden.rs"),
        include_str!("database.rs"),
        include_str!("edit.rs"),
        include_str!("hardware_key.rs"),
        include_str!("password.rs"),
        include_str!("quick_unlock.rs"),
        include_str!("read.rs"),
        include_str!("strength.rs"),
        include_str!("sync.rs"),
    ]
    .concat();
    let constants = header_constants(header);
    assert!(constants.len() > 25);
    assert_eq!(constants, rust_constants(&rust));
    let declared = functions(header, &[" ", "*"]);
    assert!(declared.len() > 35);
    assert_eq!(declared, functions(&rust, &["fn "]));
}

#[test]
fn another_copy_opens_with_the_held_key_and_merges() {
    unsafe {
        let (status, database) = open(PASSWORD);
        assert_eq!(status, SV_OK);
        let mut copy = std::ptr::null_mut();
        assert_eq!(
            sv_database_open_like(database, FIXTURE.as_ptr(), FIXTURE.len(), &mut copy),
            SV_OK
        );
        sv_database_free(copy);
        assert_eq!(
            sv_database_open_like(database, b"no".as_ptr(), 2, &mut copy),
            SV_NOT_KDBX
        );
        assert!(copy.is_null());
        assert_eq!(
            sv_database_open_like(database, FIXTURE.as_ptr(), FIXTURE.len(), &mut copy),
            SV_OK
        );

        let mut changes = SvMergeChanges {
            added: 9,
            modified: 9,
            moved: 9,
            deleted: 9,
            metadata: true,
        };
        assert_eq!(sv_database_merge(database, copy, &mut changes), SV_OK);
        assert_eq!(
            (
                changes.added,
                changes.modified,
                changes.moved,
                changes.deleted
            ),
            (0, 0, 0, 0)
        );
        assert!(!changes.metadata);
        assert_eq!(
            sv_database_merge(database, database, &mut changes),
            SV_INVALID_ARGUMENT
        );
        sv_database_free(copy);
        sv_database_free(database);
    }
}

#[test]
fn sync_settings_round_trip_through_the_entry() {
    unsafe {
        let (status, database) = open(PASSWORD);
        assert_eq!(status, SV_OK);
        let mut value = SvString::EMPTY;
        assert_eq!(
            sv_database_sync_setting(database, SV_SYNC_SERVER, &mut value),
            SV_NOT_FOUND
        );
        let field = |text: &str| (text.as_ptr(), text.len());
        let (server, server_length) = field("https://cloud.example.org");
        let (user, user_length) = field("alice");
        let (password, password_length) = field("app-password");
        let (path, path_length) = field("/Passwords/db.kdbx");
        let mut uuid = [0u8; UUID_LENGTH];
        assert_eq!(
            sv_database_set_sync_settings(
                database,
                server,
                server_length,
                user,
                user_length,
                password,
                password_length,
                path,
                path_length,
                std::ptr::null(),
                0,
                0,
                uuid.as_mut_ptr(),
            ),
            SV_OK
        );
        assert_ne!(uuid, [0u8; UUID_LENGTH]);
        for (setting, expected) in [
            (SV_SYNC_SERVER, "https://cloud.example.org"),
            (SV_SYNC_USER, "alice"),
            (SV_SYNC_APP_PASSWORD, "app-password"),
            (SV_SYNC_PATH, "/Passwords/db.kdbx"),
            (SV_SYNC_CERTIFICATE, ""),
        ] {
            let mut value = SvString::EMPTY;
            assert_eq!(
                sv_database_sync_setting(database, setting, &mut value),
                SV_OK
            );
            assert_eq!(take(value), expected);
        }
        assert_eq!(
            sv_database_sync_setting(database, 9, &mut value),
            SV_INVALID_ARGUMENT
        );
        sv_database_free(database);
    }
}

unsafe extern "C" fn one_bit_per_byte(password: *const std::ffi::c_char) -> f64 {
    std::ffi::CStr::from_ptr(password).to_bytes().len() as f64
}

unsafe extern "C" fn count_and_cancel(context: *mut std::ffi::c_void) -> bool {
    *context.cast::<u32>() += 1;
    true
}

#[test]
fn rates_text_through_the_estimator_it_is_given() {
    unsafe {
        let password = "geheim";
        assert_eq!(
            sv_password_entropy(password.as_ptr(), password.len(), Some(one_bit_per_byte)),
            6.0
        );
        assert!(sv_password_entropy(password.as_ptr(), password.len(), None) < 0.0);
        let invalid = [0xffu8, 0xfe];
        assert!(sv_password_entropy(invalid.as_ptr(), invalid.len(), Some(one_bit_per_byte)) < 0.0);
    }
    assert_eq!(sv_password_quality(39.0), SV_QUALITY_POOR);
    assert_eq!(sv_password_quality(40.0), SV_QUALITY_WEAK);
    assert_eq!(sv_password_quality(75.0), SV_QUALITY_GOOD);
    assert_eq!(sv_password_quality(100.0), SV_QUALITY_EXCELLENT);
    assert_eq!(sv_password_excellent_bits(), 100.0);
}

#[test]
fn reports_the_weak_passwords_of_the_fixture() {
    unsafe {
        let (status, database) = open(PASSWORD);
        assert_eq!(status, SV_OK);

        let mut report = std::ptr::null_mut();
        assert_eq!(
            sv_database_password_report(
                database,
                Some(one_bit_per_byte),
                None,
                std::ptr::null_mut(),
                &mut report
            ),
            SV_OK
        );
        let length = sv_password_report_length(report);
        assert!(length > 0);
        assert!(sv_password_report_checked(report) >= length);
        let mut previous = 0.0;
        for index in 0..length {
            let mut uuid = [0u8; UUID_LENGTH];
            assert_eq!(
                sv_password_report_uuid(report, index, uuid.as_mut_ptr()),
                SV_OK
            );
            let mut title = SvString::EMPTY;
            assert_eq!(
                sv_password_report_text(report, index, SV_COLUMN_TITLE, &mut title),
                SV_OK
            );
            assert!(!take(title).is_empty());
            let bits = sv_password_report_bits(report, index);
            let quality = sv_password_report_quality(report, index);
            assert_eq!(quality, sv_password_quality(bits));
            // Weak ones first, in rising order; the others are listed for a
            // shared password.
            if quality <= SV_QUALITY_WEAK {
                assert!(bits >= previous);
                previous = bits;
            } else {
                assert!(sv_password_report_shared_with(report, index) > 0);
            }
        }
        assert_eq!(
            sv_password_report_uuid(report, length, [0u8; UUID_LENGTH].as_mut_ptr()),
            SV_NOT_FOUND
        );
        assert!(sv_password_report_bits(report, length) < 0.0);
        sv_password_report_free(report);

        let mut calls = 0u32;
        let mut cancelled = std::ptr::null_mut();
        assert_eq!(
            sv_database_password_report(
                database,
                Some(one_bit_per_byte),
                Some(count_and_cancel),
                (&mut calls as *mut u32).cast(),
                &mut cancelled
            ),
            SV_CANCELLED
        );
        assert!(cancelled.is_null());
        assert_eq!(calls, 1);
        assert_eq!(
            sv_database_password_report(database, None, None, std::ptr::null_mut(), &mut cancelled),
            SV_INVALID_ARGUMENT
        );
        sv_database_free(database);
    }
}

mod hardware_key {
    use super::super::hardware_key::*;
    use super::super::quick_unlock::*;
    use super::*;
    use crate::software_key::{respond, SECRET};
    use std::ptr::{null, null_mut};

    const FILE: &[u8] = include_bytes!("../../tests/fixtures/kdbx4-hardware-key.kdbx");
    const KEY_ONLY: &[u8] = include_bytes!("../../tests/fixtures/kdbx4-hardware-key-only.kdbx");
    const WITH_KEY_FILE: &[u8] =
        include_bytes!("../../tests/fixtures/kdbx4-hardware-key-keyfile.kdbx");
    const KEY_FILE: &[u8] = include_bytes!("../../tests/fixtures/fixture.keyx");
    const KDBX31: &[u8] = include_bytes!("../../tests/fixtures/kdbx31-aeskdf.kdbx");
    const OTHER_SECRET: [u8; 20] = [0x0c; 20];
    const DEVICE: [u8; 32] = [7; 32];
    const PIN: &[u8] = b"271828";

    unsafe fn request(file: &[u8], for_save: bool) -> (i32, *mut SvKeyRequest) {
        let mut request = null_mut();
        let status = sv_key_request_new(
            file.as_ptr(),
            file.len(),
            DEVICE.as_ptr(),
            DEVICE.len(),
            for_save,
            &mut request,
        );
        (status, request)
    }

    unsafe fn answered_by(secret: &[u8], file: &[u8], for_save: bool) -> *mut SvKeyRequest {
        let (status, request) = request(file, for_save);
        assert_eq!(status, SV_OK);
        for index in 0..sv_key_request_length(request) {
            let mut challenge = [0; SV_KEY_CHALLENGE_LENGTH];
            assert_eq!(
                sv_key_request_challenge(request, index, challenge.as_mut_ptr()),
                SV_OK
            );
            let response = respond(secret, &challenge);
            assert_eq!(
                sv_key_request_answer(request, index, response.as_ptr()),
                SV_OK
            );
        }
        request
    }

    unsafe fn answered(file: &[u8], for_save: bool) -> *mut SvKeyRequest {
        answered_by(&SECRET, file, for_save)
    }

    unsafe fn open_with(
        file: &[u8],
        password: Option<&[u8]>,
        key_file: &[u8],
        request: *const SvKeyRequest,
    ) -> (i32, *mut SvDatabase) {
        let given = password.unwrap_or_default();
        let mut database = null_mut();
        let status = sv_database_open_with_key(
            file.as_ptr(),
            file.len(),
            given.as_ptr(),
            given.len(),
            password.is_some(),
            key_file.as_ptr(),
            key_file.len(),
            request,
            &mut database,
        );
        assert_eq!(database.is_null(), status != SV_OK);
        (status, database)
    }

    unsafe fn opened() -> *mut SvDatabase {
        let request = answered(FILE, false);
        let (status, database) = open_with(FILE, Some(PASSWORD), b"", request);
        assert_eq!(status, SV_OK);
        sv_key_request_free(request);
        database
    }

    unsafe fn save_with(database: *const SvDatabase, request: *mut SvKeyRequest) -> (i32, Vec<u8>) {
        let mut file = SvBytes::EMPTY;
        let status = sv_database_save_with_key(database, request, &mut file);
        let copy = bytes(file.data, file.length).unwrap().to_vec();
        sv_bytes_free(file);
        (status, copy)
    }

    unsafe fn save(database: *const SvDatabase) -> Vec<u8> {
        let request = answered(b"", true);
        let (status, file) = save_with(database, request);
        assert_eq!(status, SV_OK);
        sv_key_request_free(request);
        file
    }

    unsafe fn open_like(like: *const SvDatabase, file: &[u8]) -> (i32, *mut SvDatabase) {
        let mut database = null_mut();
        let status = sv_database_open_like(like, file.as_ptr(), file.len(), &mut database);
        (status, database)
    }

    unsafe fn open_like_with_key(
        like: *const SvDatabase,
        file: &[u8],
        request: *const SvKeyRequest,
    ) -> (i32, *mut SvDatabase) {
        let mut database = null_mut();
        let status =
            sv_database_open_like_with_key(like, file.as_ptr(), file.len(), request, &mut database);
        (status, database)
    }

    unsafe fn has_credentials(database: *const SvDatabase, password: &[u8], file: &[u8]) -> bool {
        sv_database_has_credentials(
            database,
            password.as_ptr(),
            password.len(),
            file.as_ptr(),
            file.len(),
        )
    }

    #[test]
    fn requests_check_their_arguments() {
        unsafe {
            let new = |data: *const u8, length, secret_length| {
                let mut request = null_mut();
                let status = sv_key_request_new(
                    data,
                    length,
                    DEVICE.as_ptr(),
                    secret_length,
                    true,
                    &mut request,
                );
                assert_eq!(request.is_null(), status != SV_OK);
                sv_key_request_free(request);
                status
            };
            assert_eq!(new(null(), 0, 32), SV_OK);
            assert_eq!(new(null(), 0, 31), SV_INVALID_ARGUMENT);
            assert_eq!(new(null(), 9, 32), SV_INVALID_ARGUMENT);
            assert_eq!(new(FILE.as_ptr(), FILE.len(), 32), SV_OK);
            assert_eq!(new(FILE.as_ptr(), 100, 32), SV_CORRUPTED);
            assert_eq!(new(PASSWORD.as_ptr(), PASSWORD.len(), 32), SV_NOT_KDBX);
            assert_eq!(
                new(KDBX31.as_ptr(), KDBX31.len(), 32),
                SV_UNSUPPORTED_FORMAT
            );
            assert_eq!(
                sv_key_request_new(null(), 0, null(), 32, true, &mut null_mut()),
                SV_INVALID_ARGUMENT
            );
            assert_eq!(
                sv_key_request_new(null(), 0, DEVICE.as_ptr(), 32, true, null_mut()),
                SV_INVALID_ARGUMENT
            );

            let (_, request) = request(FILE, true);
            assert_eq!(sv_key_request_length(request), 5);
            let mut challenge = [0; SV_KEY_CHALLENGE_LENGTH];
            let response = [0; SV_KEY_RESPONSE_LENGTH];
            for status in [
                sv_key_request_challenge(request, 5, challenge.as_mut_ptr()),
                sv_key_request_challenge(request, 0, null_mut()),
                sv_key_request_challenge(null(), 0, challenge.as_mut_ptr()),
                sv_key_request_answer(request, 5, response.as_ptr()),
                sv_key_request_answer(request, 0, null()),
                sv_key_request_answer(null_mut(), 0, response.as_ptr()),
            ] {
                assert_eq!(status, SV_INVALID_ARGUMENT);
            }
            sv_key_request_free(request);
            assert_eq!(sv_key_request_length(null()), 0);
            sv_key_request_free(null_mut());
        }
    }

    #[test]
    fn opens_with_every_kind_of_credentials() {
        unsafe {
            for (file, password, key_file) in [
                (FILE, Some(PASSWORD), &b""[..]),
                (WITH_KEY_FILE, Some(PASSWORD), KEY_FILE),
                (KEY_ONLY, None, b""),
            ] {
                let request = answered(file, false);
                let (status, database) = open_with(file, password, key_file, request);
                assert_eq!(status, SV_OK);
                assert!(sv_database_uses_hardware_key(database));
                let given = password.unwrap_or_default();
                assert!(has_credentials(database, given, key_file));
                assert!(!has_credentials(database, b"wrong", key_file));
                assert!(!has_credentials(database, given, b"another key file"));
                sv_database_free(database);
                sv_key_request_free(request);
            }
        }
    }

    #[test]
    fn opening_reports_what_is_wrong() {
        unsafe {
            let request = answered(FILE, false);
            for (file, password, key_file, status) in [
                (FILE, &b"wrong"[..], &b""[..], SV_INVALID_CREDENTIALS),
                (FILE, PASSWORD, KEY_FILE, SV_INVALID_CREDENTIALS),
                (
                    FILE,
                    PASSWORD,
                    b"<KeyFile><Meta><Version>9</Version></Meta><Key><Data>AA</Data></Key></KeyFile>",
                    SV_INVALID_KEY_FILE,
                ),
                (KEY_ONLY, PASSWORD, b"", SV_INVALID_ARGUMENT),
                (KDBX31, PASSWORD, b"", SV_UNSUPPORTED_FORMAT),
                (b"", PASSWORD, b"", SV_NOT_KDBX),
            ] {
                assert_eq!(open_with(file, Some(password), key_file, request).0, status);
            }
            assert_eq!(
                open_with(FILE, Some(PASSWORD), b"", null()).0,
                SV_INVALID_ARGUMENT
            );
            assert_eq!(
                sv_database_open_with_key(
                    FILE.as_ptr(),
                    FILE.len(),
                    PASSWORD.as_ptr(),
                    PASSWORD.len(),
                    true,
                    null(),
                    0,
                    request,
                    null_mut()
                ),
                SV_INVALID_ARGUMENT
            );
            sv_key_request_free(request);

            let other_key = answered_by(&OTHER_SECRET, FILE, false);
            assert_eq!(
                open_with(FILE, Some(PASSWORD), b"", other_key).0,
                SV_INVALID_CREDENTIALS
            );
            sv_key_request_free(other_key);
            let (_, unanswered) = self::request(FILE, false);
            assert_eq!(
                open_with(FILE, Some(PASSWORD), b"", unanswered).0,
                SV_INVALID_ARGUMENT
            );
            sv_key_request_free(unanswered);
        }
    }

    /// Otherwise the save would write a file for the second key only.
    #[test]
    fn a_request_answered_by_two_keys_opens_and_saves_nothing() {
        unsafe {
            let database = opened();
            // The key is swapped after the file or between the two save
            // challenges.
            for swapped in [2, 3] {
                let request = answered(FILE, true);
                for index in swapped..sv_key_request_length(request) {
                    let mut challenge = [0; SV_KEY_CHALLENGE_LENGTH];
                    sv_key_request_challenge(request, index, challenge.as_mut_ptr());
                    let response = respond(&OTHER_SECRET, &challenge);
                    sv_key_request_answer(request, index, response.as_ptr());
                }
                assert_eq!(
                    open_with(FILE, Some(PASSWORD), b"", request).0,
                    SV_INVALID_CREDENTIALS
                );
                assert_eq!(
                    save_with(database, request),
                    (SV_INVALID_CREDENTIALS, Vec::new())
                );
                sv_key_request_free(request);
            }
            sv_database_free(database);
        }
    }

    #[test]
    fn a_save_needs_a_request_of_its_own() {
        unsafe {
            let database = opened();
            let mut file = SvBytes::EMPTY;
            assert_eq!(sv_database_save(database, &mut file), SV_KEY_REQUIRED);
            assert!(file.data.is_null());

            let without_save = answered(FILE, false);
            let other_key = answered_by(&OTHER_SECRET, b"", true);
            let (_, unanswered) = request(b"", true);
            for (request, status) in [
                (without_save, SV_KEY_REQUIRED),
                (other_key, SV_INVALID_CREDENTIALS),
                (unanswered, SV_INVALID_ARGUMENT),
                (null_mut(), SV_INVALID_ARGUMENT),
            ] {
                assert_eq!(save_with(database, request), (status, Vec::new()));
                sv_key_request_free(request);
            }

            let request = answered(b"", true);
            assert_eq!(save_with(null(), request).0, SV_INVALID_ARGUMENT);
            assert_eq!(
                sv_database_save_with_key(database, request, null_mut()),
                SV_INVALID_ARGUMENT
            );
            // Refusals did not use the request up; a save does.
            let (status, file) = save_with(database, request);
            assert_eq!(status, SV_OK);
            assert_eq!(save_with(database, request), (SV_KEY_REQUIRED, Vec::new()));
            sv_key_request_free(request);
            sv_database_free(database);

            let request = answered(&file, false);
            let (status, reopened) = open_with(&file, Some(PASSWORD), b"", request);
            assert_eq!(status, SV_OK);
            sv_database_free(reopened);
            sv_key_request_free(request);
        }
    }

    #[test]
    fn another_copy_asks_for_the_key_once_its_seed_differs() {
        unsafe {
            let database = opened();
            let (status, copy) = open_like(database, FILE);
            assert_eq!(status, SV_OK);
            sv_database_free(copy);
            let saved = save(database);
            let (status, copy) = open_like(database, &saved);
            assert_eq!(status, SV_OK);
            sv_database_free(copy);
            assert_eq!(open_like(database, FILE), (SV_KEY_REQUIRED, null_mut()));

            let request = answered(FILE, true);
            let (status, copy) = open_like_with_key(database, FILE, request);
            assert_eq!(status, SV_OK);
            let mut changes = SvMergeChanges {
                added: 0,
                modified: 0,
                moved: 0,
                deleted: 0,
                metadata: false,
            };
            assert_eq!(sv_database_merge(database, copy, &mut changes), SV_OK);
            sv_database_free(copy);
            assert_eq!(save_with(database, request).0, SV_OK);
            for (like, file, request, status) in [
                (database, &saved[..], request, SV_INVALID_ARGUMENT),
                (database, KDBX31, request, SV_UNSUPPORTED_FORMAT),
                (database, FILE, null_mut(), SV_INVALID_ARGUMENT),
                (null_mut(), FILE, request, SV_INVALID_ARGUMENT),
            ] {
                assert_eq!(
                    open_like_with_key(like, file, request),
                    (status, null_mut())
                );
            }
            assert_eq!(
                sv_database_open_like_with_key(
                    database,
                    FILE.as_ptr(),
                    FILE.len(),
                    request,
                    null_mut()
                ),
                SV_INVALID_ARGUMENT
            );
            sv_key_request_free(request);
            let other_key = answered_by(&OTHER_SECRET, FILE, false);
            assert_eq!(
                open_like_with_key(database, FILE, other_key).0,
                SV_INVALID_CREDENTIALS
            );
            sv_key_request_free(other_key);
            sv_database_free(database);
        }
    }

    #[test]
    fn a_database_without_a_hardware_key_has_nothing_to_do_with_requests() {
        unsafe {
            let (_, database) = open(PASSWORD);
            let request = answered(FILE, true);
            assert!(!sv_database_uses_hardware_key(database));
            assert_eq!(
                save_with(database, request),
                (SV_INVALID_ARGUMENT, Vec::new())
            );
            assert_eq!(
                open_like_with_key(database, FILE, request).0,
                SV_INVALID_ARGUMENT
            );
            sv_key_request_free(request);
            sv_database_free(database);
            assert!(!sv_database_uses_hardware_key(null()));
        }
    }

    unsafe fn turn_on_quick_unlock(database: *mut SvDatabase) -> i32 {
        let mut quick_unlock = null_mut();
        let status = sv_quick_unlock_derive(
            database,
            PIN.as_ptr(),
            PIN.len(),
            6,
            DEVICE.as_ptr(),
            DEVICE.len(),
            &mut quick_unlock,
        );
        if status == SV_OK {
            assert_eq!(
                sv_database_enable_quick_unlock(database, quick_unlock),
                SV_OK
            );
        }
        status
    }

    unsafe fn ticket_of(database: *const SvDatabase) -> *mut SvTicket {
        let mut ticket = null_mut();
        assert_eq!(sv_ticket_issue(database, &mut ticket), SV_OK);
        ticket
    }

    unsafe fn open_ticket(
        ticket: *mut SvTicket,
        pin: &[u8],
        request: *const SvKeyRequest,
    ) -> (i32, *mut SvDatabase) {
        let mut database = null_mut();
        let status = sv_ticket_open_with_key(
            ticket,
            FILE.as_ptr(),
            FILE.len(),
            pin.as_ptr(),
            pin.len(),
            request,
            &mut database,
        );
        (status, database)
    }

    #[test]
    fn a_ticket_of_such_a_database_needs_pin_and_key() {
        unsafe {
            let database = opened();
            assert_eq!(turn_on_quick_unlock(database), SV_OK);
            let request = answered(FILE, false);

            let ticket = ticket_of(database);
            assert!(sv_ticket_uses_hardware_key(ticket));
            let mut out = null_mut();
            assert_eq!(
                sv_ticket_open(
                    ticket,
                    FILE.as_ptr(),
                    FILE.len(),
                    PIN.as_ptr(),
                    PIN.len(),
                    &mut out
                ),
                SV_KEY_REQUIRED
            );
            assert!(out.is_null());

            let (status, reopened) = open_ticket(ticket_of(database), PIN, request);
            assert_eq!(status, SV_OK);
            assert!(sv_database_uses_hardware_key(reopened));
            assert!(has_credentials(reopened, PASSWORD, b""));
            sv_database_free(reopened);

            let other_file = answered(KEY_ONLY, false);
            let other_key = answered_by(&OTHER_SECRET, FILE, false);
            for (pin, request, status) in [
                (&b"271829"[..], request, SV_INVALID_CREDENTIALS),
                (PIN, other_key, SV_INVALID_CREDENTIALS),
                (PIN, other_file, SV_INVALID_ARGUMENT),
                (PIN, null_mut(), SV_INVALID_ARGUMENT),
            ] {
                assert_eq!(
                    open_ticket(ticket_of(database), pin, request),
                    (status, null_mut())
                );
            }
            sv_key_request_free(other_key);
            sv_key_request_free(other_file);
            assert_eq!(open_ticket(null_mut(), PIN, request).0, SV_INVALID_ARGUMENT);
            assert!(!sv_ticket_uses_hardware_key(null()));
            sv_ticket_free(ticket_of(database));
            sv_database_free(database);

            // A ticket of a database without a hardware key takes no request.
            let (_, plain) = open(PASSWORD);
            assert_eq!(turn_on_quick_unlock(plain), SV_OK);
            let ticket = ticket_of(plain);
            assert!(!sv_ticket_uses_hardware_key(ticket));
            assert_eq!(open_ticket(ticket, PIN, request).0, SV_INVALID_ARGUMENT);
            sv_database_free(plain);
            sv_key_request_free(request);
        }
    }

    #[test]
    fn a_database_with_the_key_alone_takes_no_pin() {
        unsafe {
            let request = answered(KEY_ONLY, false);
            let (_, database) = open_with(KEY_ONLY, None, b"", request);
            assert_eq!(turn_on_quick_unlock(database), SV_INVALID_ARGUMENT);
            sv_database_free(database);
            sv_key_request_free(request);
        }
    }
}
