#ifndef SAILVAULT_CORE_H
#define SAILVAULT_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes returned by the functions below. */
enum {
    SV_OK = 0,
    SV_INVALID_ARGUMENT = 1,
    SV_NOT_KDBX = 2,
    SV_UNSUPPORTED_FORMAT = 4,
    SV_INVALID_CREDENTIALS = 5,
    SV_INVALID_KEY_FILE = 6,
    SV_CORRUPTED = 7,
    SV_LIMIT_EXCEEDED = 8,
    SV_NOT_FOUND = 9,
    /* Serializing the database failed, or the result did not decrypt back to
     * the same content; nothing was handed out. */
    SV_WRITE_FAILED = 10,
    SV_RANDOM_UNAVAILABLE = 11,
    /* The file is not a Bitwarden/Vaultwarden JSON export. */
    SV_NOT_AN_EXPORT = 12,
    /* sv_database_password_report was stopped by its cancelled callback. */
    SV_CANCELLED = 13,
    /* The database is protected with a hardware key, and the step needs an
     * answer of the key that the core does not hold. Nothing changed. */
    SV_KEY_REQUIRED = 14
};

/* Kinds of Bitwarden exports, from sv_bitwarden_export_kind. */
enum {
    SV_EXPORT_UNENCRYPTED = 0,
    SV_EXPORT_PASSWORD_PROTECTED = 1,
    /* Encrypted with the account key; cannot be imported. */
    SV_EXPORT_ACCOUNT_RESTRICTED = 2
};

/* Key derivation levels for sv_database_create and sv_database_set_kdf_level:
 * Argon2id with 256 MiB and 3 iterations, 512 MiB and 4, or 1 GiB and 4
 * (about 1, 2.5 and 5 s per unlock and save on the Jolla Phone). */
enum { SV_KDF_STANDARD = 0, SV_KDF_HIGH = 1, SV_KDF_MAXIMUM = 2 };

/* Character classes for sv_generate_password, combined with bitwise or. */
enum {
    SV_CLASS_LOWER = 1,
    SV_CLASS_UPPER = 2,
    SV_CLASS_DIGITS = 4,
    SV_CLASS_SYMBOLS = 8
};

enum { SV_UUID_LENGTH = 16 };

/* Password quality levels, with KeePassXC's limits: under 40 bits, under 75,
 * under 100, and from 100 bits on. */
enum {
    SV_QUALITY_POOR = 0,
    SV_QUALITY_WEAK = 1,
    SV_QUALITY_GOOD = 2,
    SV_QUALITY_EXCELLENT = 3
};

/* Columns for sv_list_text and sv_password_report_text. */
enum { SV_COLUMN_TITLE = 0, SV_COLUMN_USER_NAME = 1, SV_COLUMN_GROUP = 2 };

typedef struct SvDatabase SvDatabase;
typedef struct SvList SvList;
typedef struct SvFieldList SvFieldList;
typedef struct SvImport SvImport;
typedef struct SvPasswordReport SvPasswordReport;
typedef struct SvQuickUnlock SvQuickUnlock;
typedef struct SvStoredQuickUnlock SvStoredQuickUnlock;
typedef struct SvTicket SvTicket;
typedef struct SvKeyRequest SvKeyRequest;

/* UTF-8, not NUL-terminated. Release with sv_string_free, which zeroizes it. */
typedef struct SvString {
    uint8_t *data;
    size_t length;
} SvString;

/* A serialized database file. Release with sv_bytes_free. */
typedef struct SvBytes {
    uint8_t *data;
    size_t length;
} SvBytes;

/* A field of a new entry: UTF-8 key and value, not NUL-terminated. */
/* What sv_database_merge changed. */
typedef struct SvMergeChanges {
    size_t added;
    size_t modified;
    size_t moved;
    size_t deleted;
    bool metadata;
} SvMergeChanges;

typedef struct SvField {
    const uint8_t *key;
    size_t key_length;
    const uint8_t *value;
    size_t value_length;
} SvField;

/* The format version from the first twelve bytes of a KDBX file, without
 * credentials. Major version 3 opens as KDBX 4 and is saved as KDBX 4. */
int32_t sv_kdbx_version(const uint8_t *data, size_t data_length, uint16_t *major,
                        uint16_t *minor);
/* Opens KDBX 4, and KDBX 3 as KDBX 4. Runs the KDF; call off the UI thread.
 * A database handle is not thread-safe: use it from one thread at a time. */
int32_t sv_database_open(const uint8_t *data, size_t data_length,
                         const uint8_t *password, size_t password_length, bool has_password,
                         const uint8_t *key_file, size_t key_file_length,
                         SvDatabase **out);
/* Creates a new, empty database (KDBX 4.0, AES-256, Argon2id at an SV_KDF_*
 * level) protected by a non-empty password and serializes it. Runs the KDF; call off the UI
 * thread. *out receives the unlocked handle, *file_out the file to write. */
int32_t sv_database_create(const uint8_t *password, size_t password_length, const uint8_t *name,
                           size_t name_length, uint32_t kdf_level, int64_t now, SvDatabase **out,
                           SvBytes *file_out);
/* Locks: drops and zeroizes all decrypted data. */
void sv_database_free(SvDatabase *database);
/* Opens another copy of like, such as the file on the computer, with the
 * credentials like was unlocked with; they never leave the core. Runs the
 * KDF; call off the UI thread while nothing modifies like. */
int32_t sv_database_open_like(const SvDatabase *like, const uint8_t *data, size_t data_length,
                              SvDatabase **out);
/* Merges another copy of the database into database as KeePassXC does, and
 * applies deletions recorded in either copy unless the item changed later.
 * Nothing changes on an error. */
int32_t sv_database_merge(SvDatabase *database, const SvDatabase *source, SvMergeChanges *out);
/* Nextcloud sync settings, kept in an entry of the database. */
enum {
    SV_SYNC_SERVER = 0,
    SV_SYNC_USER = 1,
    SV_SYNC_APP_PASSWORD = 2,
    SV_SYNC_PATH = 3,
    /* SHA-256 fingerprint of a pinned self-signed certificate, or empty. */
    SV_SYNC_CERTIFICATE = 4
};
/* One SV_SYNC_* setting; SV_NOT_FOUND when the database has no sync entry.
 * Free the result with sv_string_free. */
int32_t sv_database_sync_setting(const SvDatabase *database, uint32_t setting, SvString *out);
/* Stores the settings (UTF-8 each) in the sync entry, created in the root
 * group when missing; uuid_out receives its 16-byte UUID. Saved with the
 * next sv_database_save. */
int32_t sv_database_set_sync_settings(SvDatabase *database, const uint8_t *server,
                                      size_t server_length, const uint8_t *user,
                                      size_t user_length, const uint8_t *app_password,
                                      size_t app_password_length, const uint8_t *path,
                                      size_t path_length, const uint8_t *certificate,
                                      size_t certificate_length, int64_t now,
                                      uint8_t *uuid_out);
/* Quick unlock: a PIN reopens the database after a lock. The database keeps
 * a key derived from the PIN and a time limit of 1, 3, 6 or 12 hours, which
 * the caller enforces; changes are saved with the next sv_database_save. */
/* Whether a PIN is long enough, digits only and not a simple run. */
bool sv_pin_acceptable(const uint8_t *pin, size_t pin_length);
/* Whether password and key_file (empty for none) are the ones the database
 * was unlocked with; a hardware key is not asked. Fast: the KDF does not
 * run. */
bool sv_database_has_credentials(const SvDatabase *database, const uint8_t *password,
                                 size_t password_length, const uint8_t *key_file,
                                 size_t key_file_length);
enum { SV_DEVICE_SECRET_LENGTH = 32 };
/* A new random secret, written to out. The caller keeps it on this device,
 * outside the databases: without it nobody can try PINs against a copy of
 * the file, even with the master password. */
int32_t sv_device_secret_new(uint8_t *out);
/* Derives a new PIN for the database without changing it. secret is the
 * device secret. Runs the KDF twice; call off the UI thread while nothing
 * modifies database. A database with a hardware key alone takes no PIN
 * (SV_INVALID_ARGUMENT): there is no secret for a PIN to protect. */
int32_t sv_quick_unlock_derive(const SvDatabase *database, const uint8_t *pin, size_t pin_length,
                               uint32_t hours, const uint8_t *secret, size_t secret_length,
                               SvQuickUnlock **out);
void sv_quick_unlock_free(SvQuickUnlock *quick_unlock);
/* An opened database has its quick unlock off until its stored settings are
 * opened and used. The first call copies them, with the key that opens them;
 * SV_NOT_FOUND when there are none. */
int32_t sv_database_stored_quick_unlock(const SvDatabase *database, SvStoredQuickUnlock **out);
void sv_stored_quick_unlock_free(SvStoredQuickUnlock *stored);
/* Runs the KDF; call off the UI thread. SV_NOT_FOUND when the settings do
 * not count here, as with an empty secret (length 0); then remove them with
 * sv_database_disable_quick_unlock: sealed with an earlier password or KDF,
 * they may be a faster test for a guessed password than the file. A secret
 * of another wrong length, or null with a length, is SV_INVALID_ARGUMENT
 * and no reason to remove anything. */
int32_t sv_stored_quick_unlock_open(const SvStoredQuickUnlock *stored, const uint8_t *secret,
                                    size_t secret_length, SvQuickUnlock **out);
/* Always consumes quick_unlock; the database itself does not change. */
int32_t sv_database_use_quick_unlock(SvDatabase *database, SvQuickUnlock *quick_unlock);
/* 0 while the quick unlock is off. */
uint32_t sv_database_quick_unlock_hours(const SvDatabase *database);
/* Turns the quick unlock on or replaces its PIN; always consumes
 * quick_unlock. */
int32_t sv_database_enable_quick_unlock(SvDatabase *database, SvQuickUnlock *quick_unlock);
/* SV_NOT_FOUND while the quick unlock is off. */
int32_t sv_database_set_quick_unlock_hours(SvDatabase *database, uint32_t hours);
/* Also removes settings that were not opened or do not count here; changed
 * tells whether there were any. */
int32_t sv_database_disable_quick_unlock(SvDatabase *database, bool *changed);
/* The database's key, encrypted with the PIN's key, to keep in RAM after a
 * lock; SV_NOT_FOUND while the quick unlock is off. */
int32_t sv_ticket_issue(const SvDatabase *database, SvTicket **out);
/* Opens the database file with the PIN; a wrong PIN is
 * SV_INVALID_CREDENTIALS. Always consumes ticket. Runs the KDF twice; call
 * off the UI thread. */
int32_t sv_ticket_open(SvTicket *ticket, const uint8_t *data, size_t data_length,
                       const uint8_t *pin, size_t pin_length, SvDatabase **out);
void sv_ticket_free(SvTicket *ticket);

/* Hardware key: a YubiKey with HMAC-SHA1 challenge-response, as KeePassXC
 * uses it for KDBX 4. The challenge is the KDF seed of the file, and the
 * SHA-256 of the key's answer goes into the composite key after password and
 * key file. Every save draws a new seed, so every save needs the key, as in
 * KeePassXC. A request collects, in one contact with the key, the answer for
 * a file to open, the answer for one save that follows directly, or both.
 * No answer is kept for a later change.
 *
 * The core never talks to the key: the caller sends each challenge to it and
 * hands the answer back. All answers of a request must come from the same
 * slot of the same key in one uninterrupted contact, or the save writes a
 * file that the key does not open. */
enum {
    /* A challenge as the key takes it, padded as KeePassXC pads it. */
    SV_KEY_CHALLENGE_LENGTH = 64,
    SV_KEY_RESPONSE_LENGTH = 20
};
/* The challenges for one contact with the key, in this order: for this
 * device, derived from secret, the device secret of SV_DEVICE_SECRET_LENGTH
 * bytes; for the KDBX 4 file in data if data_length is not 0; if for_save,
 * for a seed drawn now, twice; and for this device again. The answer for
 * the device ties the quick unlock to the key and tells another key apart.
 * If the two answers for the device or for the save differ, two keys
 * answered or the contact was faulty, and every use of the request gives
 * SV_INVALID_CREDENTIALS. A KDBX 3 file gives SV_UNSUPPORTED_FORMAT:
 * KeePassXC uses another scheme there. Free with sv_key_request_free, which
 * zeroizes the answers. Not thread-safe. */
int32_t sv_key_request_new(const uint8_t *data, size_t data_length, const uint8_t *secret,
                           size_t secret_length, bool for_save, SvKeyRequest **out);
size_t sv_key_request_length(const SvKeyRequest *request);
/* Writes challenge index, SV_KEY_CHALLENGE_LENGTH bytes, to out. */
int32_t sv_key_request_challenge(const SvKeyRequest *request, size_t index, uint8_t *out);
/* Takes the key's answer to challenge index, SV_KEY_RESPONSE_LENGTH bytes.
 * The caller wipes its own copy. */
int32_t sv_key_request_answer(SvKeyRequest *request, size_t index, const uint8_t *response);
void sv_key_request_free(SvKeyRequest *request);
/* As sv_database_open, for a KDBX 4 file protected with a hardware key, with
 * the fully answered request that was made for this file. Password and key
 * file may both be missing: KeePassXC allows the key alone. Wrong answers
 * are SV_INVALID_CREDENTIALS, like a wrong password; a request for another
 * file or with an open challenge is SV_INVALID_ARGUMENT. The request stays
 * with the caller, for a sv_database_save_with_key that follows directly. */
int32_t sv_database_open_with_key(const uint8_t *data, size_t data_length,
                                  const uint8_t *password, size_t password_length,
                                  bool has_password, const uint8_t *key_file,
                                  size_t key_file_length, const SvKeyRequest *request,
                                  SvDatabase **out);
/* As sv_database_open_like, with the request made for data. Without it,
 * sv_database_open_like opens a copy of a database with a hardware key only
 * if it still has the KDF seed of the file the database was opened from or
 * last saved as, and gives SV_KEY_REQUIRED otherwise. If like has no
 * hardware key, this gives SV_INVALID_ARGUMENT. */
int32_t sv_database_open_like_with_key(const SvDatabase *like, const uint8_t *data,
                                       size_t data_length, const SvKeyRequest *request,
                                       SvDatabase **out);
bool sv_database_uses_hardware_key(const SvDatabase *database);
/* As sv_database_save, for a database with a hardware key, which
 * sv_database_save refuses with SV_KEY_REQUIRED: the seed of the fully
 * answered request, made with for_save, becomes the KDF seed of the file.
 * The request's answer for this device must be the one the database was
 * opened with: SV_INVALID_CREDENTIALS means another key or slot answered,
 * and nothing is written. A request saves once, also when the save fails
 * later; after that, or without for_save, it gives SV_KEY_REQUIRED. It still
 * opens the file it was made for, before or after. The core cannot check
 * the answer for the save without the key: only an unlock proves that the
 * file opens. */
int32_t sv_database_save_with_key(const SvDatabase *database, SvKeyRequest *request,
                                  SvBytes *out);
/* Whether the ticket is of a database with a hardware key. Then
 * sv_ticket_open gives SV_KEY_REQUIRED, and sv_ticket_open_with_key opens it
 * with the PIN and the request made for data. Both always consume ticket. */
bool sv_ticket_uses_hardware_key(const SvTicket *ticket);
int32_t sv_ticket_open_with_key(SvTicket *ticket, const uint8_t *data, size_t data_length,
                                const uint8_t *pin, size_t pin_length,
                                const SvKeyRequest *request, SvDatabase **out);

/* Whether the database was read from a KDBX 3 file. */
int32_t sv_database_from_kdbx3(const SvDatabase *database, bool *from_kdbx3);
/* Switches the key derivation to Argon2id at an SV_KDF_* level from the
 * next save on. */
int32_t sv_database_set_kdf_level(SvDatabase *database, uint32_t kdf_level);

int32_t sv_database_search(const SvDatabase *database, const uint8_t *query, size_t query_length,
                           SvList **out);
/* group_uuid NULL means the root group. Subgroups come before entries. */
int32_t sv_database_group(const SvDatabase *database, const uint8_t *group_uuid, SvList **out);
/* Every group outside the recycle bin, parents first, as move targets; with
 * exclude_uuid set, without that group and its subgroups. The group column
 * holds the path of the parent groups. */
int32_t sv_database_groups(const SvDatabase *database, const uint8_t *exclude_uuid, SvList **out);

size_t sv_list_length(const SvList *list);
int32_t sv_list_uuid(const SvList *list, size_t index, uint8_t *uuid_out);
bool sv_list_is_group(const SvList *list, size_t index);
int32_t sv_list_text(const SvList *list, size_t index, uint32_t column, SvString *out);
void sv_list_free(SvList *list);

/* Entry versions: -1 is the current state, 0 and up index the history items,
 * oldest first. */
enum { SV_CURRENT_VERSION = -1 };

/* Field names and protection flags of an entry version, without values. */
int32_t sv_database_fields(const SvDatabase *database, const uint8_t *entry_uuid, int64_t version,
                           SvFieldList **out);
size_t sv_field_list_length(const SvFieldList *fields);
int32_t sv_field_list_key(const SvFieldList *fields, size_t index, SvString *out);
bool sv_field_list_is_protected(const SvFieldList *fields, size_t index);
void sv_field_list_free(SvFieldList *fields);

/* One field value, for showing or copying it. Free it as soon as possible. */
int32_t sv_database_field_value(const SvDatabase *database, const uint8_t *entry_uuid,
                                int64_t version, const uint8_t *key, size_t key_length,
                                SvString *out);
int32_t sv_database_history_length(const SvDatabase *database, const uint8_t *entry_uuid,
                                   size_t *out);
/* Seconds since the Unix epoch. */
int32_t sv_database_modification_time(const SvDatabase *database, const uint8_t *entry_uuid,
                                      int64_t version, int64_t *out);

void sv_string_free(SvString string);

/* Adds an entry to a group (group_uuid NULL means the root group), in memory
 * only until sv_database_save. The five standard fields (Title, UserName,
 * Password, URL, Notes) are always written; now is in seconds since the Unix
 * epoch. Writes the entry's UUID to uuid_out. Refused inside the recycle
 * bin. */
int32_t sv_database_add_entry(SvDatabase *database, const uint8_t *group_uuid,
                              const SvField *fields, size_t field_count, int64_t now,
                              uint8_t *uuid_out);

/* Adds a group (parent_uuid NULL means the root group) and writes its UUID to
 * uuid_out. Refused inside the recycle bin and for an empty name. */
int32_t sv_database_add_group(SvDatabase *database, const uint8_t *parent_uuid,
                              const uint8_t *name, size_t name_length, int64_t now,
                              uint8_t *uuid_out);
/* Whether an entry or group is the recycle bin or inside it; no new entries
 * or groups are added there. */
int32_t sv_database_in_recycle_bin(const SvDatabase *database, const uint8_t *uuid, bool *out);

/* Sets fields of an entry. A changed entry keeps its previous state as a
 * history item; changed_out says whether anything changed. */
int32_t sv_database_update_entry(SvDatabase *database, const uint8_t *entry_uuid,
                                 const SvField *fields, size_t field_count, int64_t now,
                                 bool *changed_out);
/* Moves an entry to the end of another group; moved_out is false when it is
 * already there. */
int32_t sv_database_move_entry(SvDatabase *database, const uint8_t *entry_uuid,
                               const uint8_t *group_uuid, int64_t now, bool *moved_out);
/* Moves an entry or a group (with everything in it) to the recycle bin, or
 * removes it for good when it is already there, is or holds the bin, or the
 * bin is disabled (permanent_out says which). The root group is refused. */
int32_t sv_database_delete_item(SvDatabase *database, const uint8_t *uuid, int64_t now,
                                bool *permanent_out);
int32_t sv_database_delete_is_permanent(const SvDatabase *database, const uint8_t *uuid,
                                        bool *out);

/* Leaves an entry out of password reports or takes it in again, as "Exclude
 * from database reports" in KeePassXC: the KDBX 4.1 element QualityCheck set
 * to false. It counts as a change of the entry (history item, modification
 * time), and a KDBX 4.0 file is saved as 4.1 from the first exclusion on, as
 * KeePassXC saves it. Taking an entry in again also removes the older mark,
 * the entry CustomData key KnownBad. */
int32_t sv_database_set_excluded_from_reports(SvDatabase *database, const uint8_t *entry_uuid,
                                              bool excluded, int64_t now, bool *changed_out);

/* Groups: a rename updates the modification time; a move takes the content
 * along and is refused for the root group and into the group itself. */
int32_t sv_database_rename_group(SvDatabase *database, const uint8_t *group_uuid,
                                 const uint8_t *name, size_t name_length, int64_t now,
                                 bool *changed_out);
int32_t sv_database_move_group(SvDatabase *database, const uint8_t *group_uuid,
                               const uint8_t *parent_uuid, int64_t now, bool *moved_out);

/* Recycle bin: restore moves an entry or group back to the group it was
 * deleted from, or to the root group; emptying removes everything in the bin
 * for good and records it as deleted. sv_database_recycle_bin gives
 * SV_NOT_FOUND when there is no bin. */
int32_t sv_database_restore(SvDatabase *database, const uint8_t *uuid, int64_t now);
int32_t sv_database_empty_recycle_bin(SvDatabase *database, int64_t now, bool *changed_out);
int32_t sv_database_recycle_bin(const SvDatabase *database, uint8_t *uuid_out);

/* Serializes the database with fresh seeds and verifies it by decrypting it
 * again. Runs the KDF; call off the UI thread. Other threads may read the
 * database meanwhile but must not modify or free it. With a hardware key it
 * gives SV_KEY_REQUIRED: use sv_database_save_with_key. */
int32_t sv_database_save(const SvDatabase *database, SvBytes *out);
void sv_bytes_free(SvBytes bytes);

/* A random password of length characters (4 to 128) drawn from the selected
 * SV_CLASS_* classes, each used at least once. Free it with sv_string_free. */
int32_t sv_generate_password(size_t length, uint32_t classes, SvString *out);

/* The password strength estimator: rates zero-terminated UTF-8 text and
 * returns its entropy in bits. It is not part of the core; the caller passes
 * it in (sv_estimate in src/estimator.h). It must not keep the pointer or
 * call back into this API. It can take seconds for some passwords, so call
 * the functions that use it off the UI thread. */
typedef double (*SvEstimator)(const char *password);
/* Asked before each estimate of a report; true stops it. */
typedef bool (*SvCancelled)(void *context);

/* The entropy in bits of UTF-8 text, or a negative number for invalid
 * arguments. The estimator gets at most the first 256 UTF-16 units,
 * zero-terminated and up to the first zero byte, in memory that is wiped;
 * each further unit counts with their average, as in KeePassXC. */
double sv_password_entropy(const uint8_t *password, size_t password_length,
                           SvEstimator estimator);
/* The SV_QUALITY_* level of an entropy in bits. */
uint32_t sv_password_quality(double bits);
/* The entropy from which a password is SV_QUALITY_EXCELLENT. */
double sv_password_excellent_bits(void);

/* Rates the password of every current entry outside the recycle bin, except
 * empty ones and entries KeePassXC excludes from its reports (QualityCheck
 * false, or the entry CustomData key KnownBad), and lists those rated Poor
 * or Weak or sharing their password with other entries: the weakest first,
 * then those listed only for a shared password. Each password is lent to the
 * estimator as in sv_password_entropy and compared inside the core; none is
 * in the result. cancelled may be null; SV_CANCELLED when it returned true.
 * Other threads may read the database meanwhile but must not modify or free
 * it. Free the report with sv_password_report_free. */
int32_t sv_database_password_report(const SvDatabase *database, SvEstimator estimator,
                                    SvCancelled cancelled, void *context,
                                    SvPasswordReport **out);
size_t sv_password_report_length(const SvPasswordReport *report);
/* Entries whose password was rated. */
size_t sv_password_report_checked(const SvPasswordReport *report);
int32_t sv_password_report_uuid(const SvPasswordReport *report, size_t index,
                                uint8_t *uuid_out);
int32_t sv_password_report_text(const SvPasswordReport *report, size_t index, uint32_t column,
                                SvString *out);
/* Negative for no such entry. */
double sv_password_report_bits(const SvPasswordReport *report, size_t index);
uint32_t sv_password_report_quality(const SvPasswordReport *report, size_t index);
/* How many other rated entries have the same password. */
size_t sv_password_report_shared_with(const SvPasswordReport *report, size_t index);
/* The entries outside the recycle bin that are excluded from reports, in the
 * order of the groups; text takes SV_COLUMN_*. */
size_t sv_password_report_excluded_length(const SvPasswordReport *report);
int32_t sv_password_report_excluded_uuid(const SvPasswordReport *report, size_t index,
                                         uint8_t *uuid_out);
int32_t sv_password_report_excluded_text(const SvPasswordReport *report, size_t index,
                                         uint32_t column, SvString *out);
void sv_password_report_free(SvPasswordReport *report);

/* Bitwarden/Vaultwarden JSON exports. The kind comes from the top level only.
 * sv_bitwarden_read decrypts a password-protected export (a wrong password
 * gives SV_INVALID_CREDENTIALS) and maps it to a group named group_name; it
 * runs the export's KDF, so call it off the UI thread. sv_database_import
 * merges that group in one step into the root group's group of the same
 * name, created when missing: entries are matched by the Bitwarden item ID,
 * the newer side wins and the other becomes a history item, deleted entries
 * stay deleted and nothing is removed. It writes how many entries were added
 * and updated. sv_import_free zeroizes the import. */
int32_t sv_bitwarden_export_kind(const uint8_t *data, size_t length, int32_t *kind_out);
int32_t sv_bitwarden_read(const uint8_t *data, size_t length, const uint8_t *password,
                          size_t password_length, bool has_password, const uint8_t *group_name,
                          size_t group_name_length, SvImport **out);
int32_t sv_database_import(SvDatabase *database, const SvImport *import, int64_t now,
                           size_t *added_out, size_t *updated_out);
void sv_import_free(SvImport *import);

#ifdef __cplusplus
}
#endif

#endif /* SAILVAULT_CORE_H */
