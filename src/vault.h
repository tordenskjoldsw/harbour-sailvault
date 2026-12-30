#ifndef VAULT_H
#define VAULT_H

#include <QByteArray>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QVariantList>
#include <QVariantMap>

#include <atomic>
#include <functional>
#include <memory>

#include "autolock.h"
#include "clipboardguard.h"
#include "corebridge.h"
#include "quickunlock.h"

// Owns the unlocked database handle and the lock state. QML gets list
// titles and user names, and field values one at a time when a page shows,
// copies or edits them; everything else stays in the Rust core.
//
// AutoLock and ClipboardGuard keep their deadlines, which are checked again
// before every access.
//
// An edit changes the database in memory and starts a save at once. While
// the save runs on a pool thread the handle is read-only for everyone, and
// a lock request waits for the save to finish.
class MergeTask;

class Vault : public QObject
{
    Q_OBJECT
    Q_PROPERTY(State state READ state NOTIFY stateChanged)
    Q_PROPERTY(Error error READ error NOTIFY errorChanged)
    Q_PROPERTY(bool saving READ saving NOTIFY savingChanged)
    Q_PROPERTY(bool merging READ merging NOTIFY mergingChanged)
    Q_PROPERTY(bool reporting READ reporting NOTIFY reportingChanged)
    Q_PROPERTY(bool dirty READ dirty NOTIFY dirtyChanged)
    Q_PROPERTY(QString databaseName READ databaseName WRITE setDatabaseName NOTIFY databaseNameChanged)
    Q_PROPERTY(QString sourcePath READ sourcePath WRITE setSourcePath NOTIFY sourcePathChanged)
    Q_PROPERTY(QString sourceKeyFilePath READ sourceKeyFilePath WRITE setSourceKeyFilePath NOTIFY sourceKeyFilePathChanged)
    Q_PROPERTY(bool sourceFromKdbx3 READ sourceFromKdbx3 NOTIFY sourcePathChanged)
    Q_PROPERTY(QStringList addedOriginals READ addedOriginals NOTIFY addedOriginalsChanged)
    // The locked database can be reopened with its PIN.
    Q_PROPERTY(bool quickUnlockReady READ quickUnlockReady NOTIFY quickUnlockReadyChanged)
    // The time limit in hours, 0 while the quick unlock is off or the
    // database is locked.
    Q_PROPERTY(int quickUnlockHours READ quickUnlockHours NOTIFY quickUnlockChanged)
    // The settings are still being read after an unlock.
    Q_PROPERTY(bool loadingQuickUnlock READ loadingQuickUnlock NOTIFY quickUnlockChanged)
    // A requested lock waits for a running task.
    Q_PROPERTY(bool locking READ locking NOTIFY lockingChanged)
    Q_PROPERTY(int clipboardClearSeconds READ clipboardClearSeconds CONSTANT)

public:
    enum State {
        Locked,
        Unlocking,
        Unlocked
    };
    Q_ENUM(State)

    enum Error {
        NoError,
        WrongCredentials,
        WrongPin,
        InvalidKeyFile,
        NotKdbx,
        UnsupportedFormat,
        Corrupted,
        TooLarge,
        FileUnreadable,
        FileUnwritable,
        SaveFailed,
        FileExists,
        // Changes that could not be saved were discarded by a lock.
        ChangesDiscarded
    };
    Q_ENUM(Error)

    // Key derivation levels of a new database, as SV_KDF_* in the core.
    enum KdfLevel {
        KdfStandard = SV_KDF_STANDARD,
        KdfHigh = SV_KDF_HIGH,
        KdfMaximum = SV_KDF_MAXIMUM
    };
    Q_ENUM(KdfLevel)

    // Results of moveEntry and moveGroup.
    enum MoveResult {
        MoveRefused,
        Moved,
        AlreadyThere
    };
    Q_ENUM(MoveResult)

    explicit Vault(QObject *parent = nullptr);
    ~Vault() override;

    State state() const;
    Error error() const;
    bool saving() const;
    bool merging() const;
    // Changes in memory that no save has written yet.
    bool dirty() const;
    // The stored database that unlock opens (see Databases).
    QString databaseName() const;
    void setDatabaseName(const QString &name);
    // A database file and key file outside the app that addDatabase stores.
    QString sourcePath() const;
    void setSourcePath(const QString &path);
    QString sourceKeyFilePath() const;
    void setSourceKeyFilePath(const QString &path);
    // The source is a KDBX 3 file, which addDatabase stores as KDBX 4.
    bool sourceFromKdbx3() const;
    // The source files of the database added by the last unlock, until it
    // locks.
    QStringList addedOriginals() const;
    int clipboardClearSeconds() const;
    bool quickUnlockReady() const;
    int quickUnlockHours() const;
    bool loadingQuickUnlock() const;
    bool locking() const;

    // Null when locked, when a lock deadline has passed or while a requested
    // lock waits for a save.
    const SvDatabase *database();
    // Merges a Bitwarden import into its group in the root group and saves
    // when anything changed; refused while a save runs or when locked.
    bool addImport(const SvImport *import, int &added, int &updated);

    Q_INVOKABLE void unlock(const QString &password);
    // Reopens the locked database with its PIN. The PIN gets one attempt;
    // after a wrong one only the master password unlocks.
    Q_INVOKABLE void unlockWithPin(const QString &pin);
    Q_INVOKABLE bool isAcceptablePin(const QString &pin) const;
    // Whether password, with the stored key file, opens the open database.
    Q_INVOKABLE bool isMasterPassword(const QString &password);
    // Turns the quick unlock on or replaces its PIN, and saves; reports
    // setPinFailed when that did not work. hours is 1, 3, 6 or 12 and counts
    // from the last time the master password was entered. It is needed here
    // too, or someone at the open app could set a PIN to come back with;
    // false when it is wrong or the vault is busy.
    Q_INVOKABLE bool setPin(const QString &pin, int hours, const QString &masterPassword);
    // A longer limit needs the master password, a shorter one does not.
    Q_INVOKABLE bool setQuickUnlockHours(int hours, const QString &masterPassword = QString());
    Q_INVOKABLE bool disableQuickUnlock();
    // Unlocks the source files and stores copies under name, which then
    // becomes the database; an existing database is never replaced. A KDBX
    // 3 source is stored as KDBX 4 with the key derivation kdfLevel.
    Q_INVOKABLE void addDatabase(const QString &name, const QString &password, int kdfLevel);
    // Creates an empty database under name, protected by password with the
    // key derivation kdfLevel, and unlocks it; an existing database is never
    // replaced.
    Q_INVOKABLE void createDatabase(const QString &name, const QString &password, int kdfLevel);
    // Deletes the addedOriginals, and nothing else.
    Q_INVOKABLE bool removeAddedOriginals();
    // Merges another copy of the database, such as the file from the
    // computer, opened with the credentials this database was unlocked
    // with, and saves. Reports mergeFinished, mergeNeedsPassword or
    // mergeFailed.
    Q_INVOKABLE void mergeFile(const QString &path);
    // The same with the file's own credentials: password, empty for none,
    // and the key file at keyFilePath, or the stored one of this database.
    Q_INVOKABLE void mergeFileWith(const QString &path, const QString &password,
                                   const QString &keyFilePath, bool useStoredKeyFile);
    // Deletes the file the last merge read, and nothing else.
    Q_INVOKABLE bool removeMergedFile();

    // For the sync: merges a downloaded copy, opened with the held
    // credentials, and saves; reports syncMergeFinished or syncMergeFailed.
    // Refused while busy.
    bool mergeData(const QByteArray &data);
    // SHA-256 of the database file as unlocked or last saved.
    QByteArray fileDigest() const;
    // One SV_SYNC_* setting as UTF-8, empty without a sync entry. The
    // caller wipes it.
    QByteArray syncSetting(uint32_t setting);
    // Stores the sync settings in the database's sync entry and saves.
    bool storeSyncSettings(const QString &server, const QString &loginName,
                           const QByteArray &appPassword, const QString &path,
                           const QByteArray &certificate);
    bool busy() const;
    bool reporting() const;
    // Rates the passwords of all entries in the background and reports
    // passwordReportFinished or passwordReportFailed; refused while busy or
    // locked. A lock or cancelPasswordReport stops it without a result.
    Q_INVOKABLE bool startPasswordReport();
    Q_INVOKABLE void cancelPasswordReport();
    // Leaves an entry out of the password report or takes it in again, as
    // KeePassXC's "Exclude from database reports", and saves. The first
    // exclusion turns a KDBX 4.0 file into 4.1.
    Q_INVOKABLE bool setExcludedFromReports(const QString &entryId, bool excluded);
    // Deletes a stored database with its key file and backups; refused
    // unless locked.
    Q_INVOKABLE bool removeDatabase(const QString &name);
    Q_INVOKABLE void lock();
    Q_INVOKABLE void clearError();
    // version -1 is the current state of an entry, 0 and up its history
    // items, oldest first. Each field has its key and whether it is shown
    // hidden: protected in the file, or a one-time password secret.
    Q_INVOKABLE QVariantList fields(const QString &entryId, int version = -1);
    Q_INVOKABLE QString fieldValue(const QString &entryId, const QString &key, int version = -1);
    Q_INVOKABLE bool copyField(const QString &entryId, const QString &key, int version = -1);
    // History items newest first, each with version, modified, title and
    // userName.
    Q_INVOKABLE QVariantList history(const QString &entryId);
    Q_INVOKABLE int historyLength(const QString &entryId);
    // fields maps field names to values; an empty groupId means the root
    // group. Each change starts a save.
    Q_INVOKABLE bool addEntry(const QString &groupId, const QVariantMap &fields);
    Q_INVOKABLE bool updateEntry(const QString &entryId, const QVariantMap &fields);
    // An empty parentId means the root group.
    Q_INVOKABLE bool addGroup(const QString &parentId, const QString &name);
    // True for the recycle bin and everything in it, where nothing new is
    // added.
    Q_INVOKABLE bool inRecycleBin(const QString &itemId);
    // Moves an entry into another group; moving out of the recycle bin
    // restores it.
    Q_INVOKABLE MoveResult moveEntry(const QString &entryId, const QString &groupId);
    Q_INVOKABLE bool renameGroup(const QString &groupId, const QString &name);
    Q_INVOKABLE MoveResult moveGroup(const QString &groupId, const QString &parentId);
    // Moves an entry or group out of the recycle bin to where it was deleted
    // from, or to the root group.
    Q_INVOKABLE bool restore(const QString &itemId);
    Q_INVOKABLE bool emptyRecycleBin();
    // Empty when the database has no recycle bin.
    Q_INVOKABLE QString recycleBinId();
    // True when deleteItem would remove the entry or group for good instead
    // of moving it to the recycle bin.
    Q_INVOKABLE bool deletesPermanently(const QString &itemId);
    // Deletes an entry, or a group with everything in it.
    Q_INVOKABLE bool deleteItem(const QString &itemId);
    Q_INVOKABLE void save();
    Q_INVOKABLE QString generatePassword(int length, bool lower, bool upper, bool digits,
                                         bool symbols) const;

signals:
    void stateChanged();
    void errorChanged();
    void savingChanged();
    void dirtyChanged();
    void databaseNameChanged();
    void sourcePathChanged();
    void sourceKeyFilePathChanged();
    void addedOriginalsChanged();
    void quickUnlockReadyChanged();
    void quickUnlockChanged();
    void setPinFailed();
    void lockingChanged();
    void lockedAutomatically();
    // The entries or groups changed; lists reload.
    void contentChanged();
    void saveFailed();
    void mergingChanged();
    void reportingChanged();
    // entries: the entries with a password rated Poor or Weak, weakest
    // first, then those that only share a password; each with id, title,
    // userName, location, bits, quality (PasswordStrength.Quality) and
    // sharedWith, the number of other entries with the same password.
    // checked: how many passwords were rated.
    // excluded: the entries left out of the report, each with id, title,
    // userName and location.
    void passwordReportFinished(const QVariantList &entries, int checked,
                                const QVariantList &excluded);
    void passwordReportFailed();
    void mergeFinished(int added, int modified, int moved, int deleted);
    void mergeNeedsPassword();
    void mergeFailed(int error);
    void syncMergeFinished(bool changed);
    void syncMergeFailed(int error);
    // A save wrote the file.
    void saved();
    // The file had been changed by another program since it was unlocked;
    // that version is kept in the backups.
    void savedOverChangedFile();

private slots:
    void onUnlockFinished(int attempt, int status, qulonglong handle, const QByteArray &digest);
    void onQuickUnlockLoaded(int attempt, int status, qulonglong handle);
    void onPinDerived(int attempt, int status, qulonglong handle);
    void onSaveFinished(int attempt, int status, const QByteArray &digest,
                        bool replacedChangedFile);
    void onMergeOpened(int attempt, int status, qulonglong handle);
    void onReportFinished(int attempt, int status, qulonglong handle);

private:
    // One edit of the database; sets changed when it changed anything.
    using Edit = std::function<int(SvDatabase *database, int64_t now, bool &changed)>;

    // Runs an edit and saves when it changed anything; refused while a save
    // runs or when locked.
    bool change(const Edit &edit);
    MoveResult move(const Edit &edit);
    QString readField(const QString &entryId, const QString &key, int version) const;
    enum class UnlockWith { MasterPassword, Pin };
    // Enters Unlocking for a task that opens the database name, copied from
    // sources when it adds one; returns the task's attempt.
    int startUnlocking(const QString &name, UnlockWith secret,
                       const QStringList &sources = QStringList());
    // Keeps what the PIN needs to reopen the database that is about to lock.
    void holdTicket();
    // Opens the stored settings in the background: it takes as long as the
    // unlock itself.
    void loadQuickUnlock();
    // Applies the opened settings once no task reads the database.
    void finishLoadingQuickUnlock();
    bool lockHasToWait() const;
    // The part of a save that runs once saving is set.
    void startSaveTask();
    void setAddedOriginals(const QStringList &paths);
    void clearSource();
    // Marks the in-memory change and starts the save.
    void commitChange();
    void lockAutomatically();
    // Clears the clipboard and locks when their deadlines have passed.
    void enforceDeadlines();
    void cancelPendingUnlock();
    void setState(State state);
    void setError(Error error);
    void setSaving(bool saving);
    void setMerging(bool merging);
    void setReporting(bool reporting);
    void startMerge(const QString &path, MergeTask *task);
    // Runs what had to wait for a task: the opened quick unlock settings,
    // then a requested lock.
    void resumePending();
    void reportSyncMerge(int status, bool changed);
    void reportFileMerge(int status, const SvMergeChanges &changes);
    void setDirty(bool dirty);
    void saveSettings() const;

    CoreDatabase m_database;
    int m_attempt = 0;
    std::shared_ptr<std::atomic_bool> m_unlockCancelled;
    State m_state = Locked;
    Error m_error = NoError;
    bool m_saving = false;
    bool m_merging = false;
    bool m_reporting = false;
    std::shared_ptr<std::atomic_bool> m_reportCancelled;
    QString m_mergePath;
    bool m_mergeForSync = false;
    QString m_mergedPath;
    bool m_dirty = false;
    // A lock requested during a save waits for it.
    enum class PendingLock { None, Manual, Automatic };
    PendingLock m_pendingLock = PendingLock::None;
    void setPendingLock(PendingLock pending);
    // SHA-256 of the file as it was unlocked or last saved.
    QByteArray m_fileDigest;
    QString m_databaseName;
    // The database the running unlock, add or create task opens.
    QString m_unlockingName;
    QStringList m_unlockingSources;
    bool m_unlockingWithPin = false;
    // When the master password was last entered, on CLOCK_BOOTTIME.
    long long m_passwordEnteredMs = 0;
    // Of the last ticket; an unlock with it has to finish by then.
    long long m_pinDeadlineMs = 0;
    bool m_loadingQuickUnlock = false;
    // The result of the loading while it waits for a task.
    struct LoadedQuickUnlock
    {
        int attempt;
        int status;
        CoreQuickUnlock quickUnlock;
    };
    std::unique_ptr<LoadedQuickUnlock> m_loadedQuickUnlock;
    QStringList m_addedOriginals;
    QString m_sourcePath;
    bool m_sourceFromKdbx3 = false;
    QString m_sourceKeyFilePath;
    AutoLock m_autoLock;
    ClipboardGuard m_clipboard;
    QuickUnlock m_quickUnlock;
};

#endif // VAULT_H
