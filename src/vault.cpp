#include "vault.h"

#include <QByteArray>
#include <QCoreApplication>
#include <QDateTime>
#include <QFile>
#include <QGuiApplication>
#include <QSettings>
#include <QThreadPool>
#include <QVector>

#include "boottime.h"
#include "corebridge.h"
#include "databasefile.h"
#include "databases.h"
#include "vaulttasks.h"

namespace {

// An entry of a password report, from its rated or its excluded list; empty
// when the report has no such entry.
QVariantMap reportItem(const SvPasswordReport *report, size_t index,
                       int32_t (*uuidOf)(const SvPasswordReport *, size_t, uint8_t *),
                       int32_t (*textOf)(const SvPasswordReport *, size_t, uint32_t, SvString *))
{
    QByteArray uuid(SV_UUID_LENGTH, Qt::Uninitialized);
    if (uuidOf(report, index, reinterpret_cast<uint8_t *>(uuid.data())) != SV_OK)
        return QVariantMap();
    const auto text = [&](uint32_t column) {
        SvString string = emptyCoreString();
        return textOf(report, index, column, &string) == SV_OK ? takeCoreString(string)
                                                               : QString();
    };
    QVariantMap item;
    item.insert(QStringLiteral("id"), QString::fromLatin1(uuid.toHex()));
    item.insert(QStringLiteral("title"), text(SV_COLUMN_TITLE));
    item.insert(QStringLiteral("userName"), text(SV_COLUMN_USER_NAME));
    item.insert(QStringLiteral("location"), text(SV_COLUMN_GROUP));
    return item;
}

Vault::Error errorFor(int status)
{
    switch (status) {
    case SV_OK:
        return Vault::NoError;
    case SV_INVALID_CREDENTIALS:
        return Vault::WrongCredentials;
    case SV_INVALID_KEY_FILE:
        return Vault::InvalidKeyFile;
    case StatusKeyFileTooLarge:
        return Vault::KeyFileTooLarge;
    case SV_NOT_KDBX:
        return Vault::NotKdbx;
    case SV_UNSUPPORTED_FORMAT:
        return Vault::UnsupportedFormat;
    case SV_LIMIT_EXCEEDED:
    case StatusTooLarge:
        return Vault::TooLarge;
    case StatusFileUnreadable:
        return Vault::FileUnreadable;
    case StatusFileUnwritable:
        return Vault::FileUnwritable;
    case StatusFileExists:
        return Vault::FileExists;
    case StatusNfcUnavailable:
        return Vault::NfcUnavailable;
    case StatusNfcOff:
        return Vault::NfcOff;
    case StatusKeyNotFound:
        return Vault::KeyNotFound;
    case StatusNotAKey:
        return Vault::NotAKey;
    case StatusSlotEmpty:
        return Vault::SlotEmpty;
    case StatusKeyRemoved:
        return Vault::KeyRemoved;
    case SV_KEY_REQUIRED:
        return Vault::KeyNeeded;
    case StatusKdbx3HardwareKey:
        return Vault::Kdbx3HardwareKey;
    case SV_WRITE_FAILED:
    case SV_RANDOM_UNAVAILABLE:
        return Vault::SaveFailed;
    default:
        return Vault::Corrupted;
    }
}

bool isKdbx3File(const QString &path)
{
    QByteArray start;
    return readFileStart(path, 12, start) == SV_OK && isKdbx3(start);
}

bool isKeySlot(int slot)
{
    return slot >= 0 && slot <= 2;
}

bool isKdfLevel(int level)
{
    return level == Vault::KdfStandard || level == Vault::KdfHigh || level == Vault::KdfMaximum;
}

uint32_t characterClass(bool selected, int flag)
{
    return selected ? static_cast<uint32_t>(flag) : 0u;
}

const long long HourMs = 60 * 60 * 1000;
const int MinPinLength = 6;
const int DefaultKeySlot = 2;
// How long a password or PIN waits for the hardware key.
const long long SecretLifetimeMs = 3 * 60 * 1000;
const int SecretWatchdogMs = 5 * 1000;

// One-time password secrets, in KeePassXC's and KeePass's attributes, are
// shown hidden even when a file stores them unprotected.
bool isOneTimePasswordSecret(const QString &key)
{
    return key == QLatin1String("otp") || key == QLatin1String("TOTP Seed")
        || key.startsWith(QLatin1String("TimeOtp-Secret"))
        || key.startsWith(QLatin1String("HmacOtp-Secret"));
}

// Another try with the key can solve these.
bool isKeyProblem(int status)
{
    return status <= StatusNfcUnavailable && status >= StatusKeyRemoved;
}

// UTF-8 copies of entry fields for the core, wiped when they go out of
// scope. The map's own QString copies cannot be wiped (see the threat model).
class CoreFields
{
public:
    explicit CoreFields(const QVariantMap &fields)
        : m_fields(fields.size())
    {
        m_buffers.reserve(2 * fields.size());
        for (auto field = fields.constBegin(); field != fields.constEnd(); ++field) {
            m_buffers.append(field.key().toUtf8());
            m_buffers.append(field.value().toString().toUtf8());
        }
        for (int index = 0; index < m_fields.size(); ++index) {
            const QByteArray &key = m_buffers.at(2 * index);
            const QByteArray &value = m_buffers.at(2 * index + 1);
            m_fields[index].key = bytePointer(key);
            m_fields[index].key_length = static_cast<size_t>(key.size());
            m_fields[index].value = bytePointer(value);
            m_fields[index].value_length = static_cast<size_t>(value.size());
        }
    }

    CoreFields(const CoreFields &) = delete;
    CoreFields &operator=(const CoreFields &) = delete;
    ~CoreFields()
    {
        for (QByteArray &buffer : m_buffers)
            secureWipe(buffer);
    }

    const SvField *data() const { return m_fields.constData(); }
    size_t count() const { return static_cast<size_t>(m_fields.size()); }

private:
    QVector<QByteArray> m_buffers;
    QVector<SvField> m_fields;
};

} // namespace

Vault::Vault(QObject *parent, const NfcKey::Access &nfc)
    : QObject(parent)
    , m_unlockCancelled(std::make_shared<std::atomic_bool>(false))
    , m_reportCancelled(std::make_shared<std::atomic_bool>(false))
    , m_keyContact(nfc)
{
    QSettings settings(Databases::settingsPath(), QSettings::IniFormat);
    const QString name = settings.value(QStringLiteral("databaseName")).toString();
    if (Databases::exists(name))
        m_databaseName = name;
    // Versions before 0.3.0 opened the files where they were; they are
    // offered for adding.
    if (m_databaseName.isEmpty()) {
        m_sourcePath = settings.value(QStringLiteral("databasePath")).toString();
        m_sourceFromKdbx3 = !m_sourcePath.isEmpty() && isKdbx3File(m_sourcePath);
        m_sourceKeyFilePath = settings.value(QStringLiteral("keyFilePath")).toString();
    }
    showLostChanges();

    connect(this, &Vault::savingChanged, this, &Vault::busyChanged);
    connect(this, &Vault::mergingChanged, this, &Vault::busyChanged);
    connect(this, &Vault::reportingChanged, this, &Vault::busyChanged);
    connect(this, &Vault::keyPromptChanged, this, &Vault::busyChanged);
    m_secretWatchdog.setInterval(SecretWatchdogMs);
    connect(&m_secretWatchdog, &QTimer::timeout, this, &Vault::enforceSecretDeadline);
    connect(&m_autoLock, &AutoLock::expired, this, &Vault::lockAutomatically);
    connect(&m_quickUnlock, &QuickUnlock::readyChanged, this, &Vault::quickUnlockReadyChanged);
    connect(this, &Vault::contentChanged, this, &Vault::quickUnlockChanged);
    connect(&m_keyContact, &KeyContact::changed, this, &Vault::keyStateChanged);
    connect(qApp, &QCoreApplication::aboutToQuit, this, &Vault::onAboutToQuit);
    connect(qApp, &QGuiApplication::applicationStateChanged, this,
            &Vault::onApplicationStateChanged);
}

Vault::~Vault()
{
    dropKey();
    cancelPendingUnlock();
    cancelPasswordReport();
    // A running save finishes writing the file first.
    QThreadPool::globalInstance()->waitForDone();
    // A task may have posted its result before it saw the cancellation;
    // deliver it now so the slot frees or locks the handle.
    QCoreApplication::sendPostedEvents(this, QEvent::MetaCall);
    m_clipboard.clear();
    m_database.reset();
}

Vault::State Vault::state() const
{
    return m_state;
}

Vault::Error Vault::error() const
{
    return m_error;
}

bool Vault::saving() const
{
    return m_saving;
}

bool Vault::merging() const
{
    return m_merging;
}

bool Vault::busy() const
{
    return m_saving || m_merging || m_reporting || m_keyPrompt != NoKeyPrompt;
}

bool Vault::lockHasToWait() const
{
    return m_saving || m_merging || m_reporting || m_loadingQuickUnlock;
}

bool Vault::usesHardwareKey() const
{
    return sv_database_uses_hardware_key(m_database.get());
}

bool Vault::reporting() const
{
    return m_reporting;
}

bool Vault::dirty() const
{
    return m_dirty;
}

bool Vault::savePutOff() const
{
    return m_savePutOff;
}

QString Vault::databaseName() const
{
    return m_databaseName;
}

void Vault::setDatabaseName(const QString &name)
{
    // Saves write to this database, so it changes only while locked.
    if (m_state != Locked || m_databaseName == name || (!name.isEmpty() && !Databases::exists(name)))
        return;
    m_databaseName = name;
    m_quickUnlock.clear();
    showLostChanges();
    emit databaseNameChanged();
}

QString Vault::sourcePath() const
{
    return m_sourcePath;
}

void Vault::setSourcePath(const QString &path)
{
    if (m_state != Locked || m_sourcePath == path)
        return;
    m_sourcePath = path;
    m_sourceFromKdbx3 = !path.isEmpty() && isKdbx3File(path);
    showLostChanges();
    emit sourcePathChanged();
}

bool Vault::sourceFromKdbx3() const
{
    return m_sourceFromKdbx3;
}

QString Vault::sourceKeyFilePath() const
{
    return m_sourceKeyFilePath;
}

void Vault::setSourceKeyFilePath(const QString &path)
{
    if (m_state != Locked || m_sourceKeyFilePath == path)
        return;
    m_sourceKeyFilePath = path;
    showLostChanges();
    emit sourceKeyFilePathChanged();
}

QStringList Vault::addedOriginals() const
{
    return m_addedOriginals;
}

bool Vault::removeAddedOriginals()
{
    bool removed = true;
    for (const QString &path : m_addedOriginals)
        removed = QFile::remove(path) && removed;
    setAddedOriginals(QStringList());
    return removed;
}

bool Vault::removeDatabase(const QString &name)
{
    if (m_state != Locked || !Databases::exists(name))
        return false;
    const QString path = Databases::databasePath(name);
    if (!QFile::remove(path))
        return false;
    if (m_databaseName == name) {
        m_databaseName.clear();
        m_quickUnlock.clear();
        setError(NoError);
        emit databaseNameChanged();
        saveSettings();
    }
    const QString keyFile = Databases::keyFilePath(name);
    const bool keyFileRemoved = !QFile::exists(keyFile) || QFile::remove(keyFile);
    const bool settingsForgotten = Databases::forgetSync(name)
        && Databases::setHardwareKeySlot(name, 0) && Databases::setUnsavedChanges(name, false);
    return removeBackups(path, Databases::backupDirectory()) && keyFileRemoved
        && settingsForgotten;
}

bool Vault::restoreOpenedVersion(const QString &name)
{
    return Databases::hasOpenedVersion(name) && bringBackVersion(name, KeptVersion::Opened);
}

bool Vault::restoreReplacedVersion(const QString &name)
{
    return Databases::hasReplacedVersion(name) && bringBackVersion(name, KeptVersion::Replaced);
}

bool Vault::bringBackVersion(const QString &name, KeptVersion kept)
{
    // The sync forgets first: with its ETag it would upload the other version
    // over a copy on the server that has more.
    if (m_state != Locked || !Databases::forgetSyncedVersion(name))
        return false;
    if (name == m_databaseName) {
        // Its ticket was issued for the other file.
        m_quickUnlock.clear();
        setError(NoError);
    }
    return bringBack(Databases::databasePath(name), Databases::backupDirectory(), kept) == SV_OK;
}

int Vault::maxKeyFileMegabytes() const
{
    return static_cast<int>(MaxKeyFileBytes / (1024 * 1024));
}

int Vault::clipboardClearSeconds() const
{
    return ClipboardGuard::ClearAfterSeconds;
}

const SvDatabase *Vault::database()
{
    enforceDeadlines();
    // A requested lock waits for the running save; nothing is read meanwhile.
    return m_pendingLock != PendingLock::None ? nullptr : m_database.get();
}

void Vault::unlock(const QString &password)
{
    if (m_state != Locked || !Databases::exists(m_databaseName))
        return;
    const QString keyFile = Databases::hasKeyFile(m_databaseName)
        ? Databases::keyFilePath(m_databaseName) : QString();
    const QString path = Databases::databasePath(m_databaseName);
    const int attempt = startUnlocking(m_databaseName, UnlockWith::MasterPassword);
    // The task owns the only copy of the password bytes and wipes it.
    const WithKey open = [this, attempt, path, keyFile](QByteArray secret, AnsweredFile file) {
        QThreadPool::globalInstance()->start(
            new UnlockTask(this, m_unlockCancelled, attempt, path, keyFile, std::move(secret),
                           std::move(file)));
    };
    const int slot = Databases::hardwareKeySlot(m_databaseName);
    if (slot == 0)
        open(password.toUtf8(), AnsweredFile());
    else
        unlockWithKey(path, slot, false, password.toUtf8(), open);
}

bool Vault::setHardwareKeySlot(const QString &name, int slot)
{
    if (m_state != Locked || !Databases::exists(name) || !isKeySlot(slot))
        return false;
    if (name == m_databaseName) {
        // Its ticket was issued for the earlier setting.
        m_quickUnlock.clear();
        setError(NoError);
    }
    return Databases::setHardwareKeySlot(name, slot);
}

void Vault::unlockWithKey(const QString &path, int slot, bool forSave, QByteArray secret,
                          const WithKey &next)
{
    holdSecret(std::move(secret));
    // Only an added file is saved in the same step.
    m_keyTarget = KeyContact::Target{path, QByteArray(), slot, forSave};
    m_withKey = next;
    waitForKey();
}

Vault::KeyPrompt Vault::keyPrompt() const
{
    return m_keyPrompt;
}

Vault::KeyState Vault::keyState() const
{
    return static_cast<KeyState>(m_keyContact.state());
}

Vault::Error Vault::keyProblem() const
{
    return m_keyContact.interrupted() ? KeyRemoved : m_keyProblem;
}

void Vault::setKeyProblem(Error problem)
{
    if (m_keyProblem == problem)
        return;
    m_keyProblem = problem;
    emit keyStateChanged();
}

int Vault::openKeySlot() const
{
    const int slot = Databases::hardwareKeySlot(m_databaseName);
    return slot == 0 ? DefaultKeySlot : slot;
}

void Vault::holdSecret(QByteArray secret)
{
    m_keySecret = std::move(secret);
    m_secretDeadlineMs = bootTimeMs() + SecretLifetimeMs;
    m_secretWatchdog.start();
}

void Vault::enforceSecretDeadline()
{
    if (!m_secretWatchdog.isActive() || bootTimeMs() < m_secretDeadlineMs)
        return;
    const Error problem = keyProblem();
    const bool unlocking = m_state == Unlocking;
    cancelKey();
    if (unlocking)
        setError(problem == NoError ? KeyNotFound : problem);
}

void Vault::promptForKey(KeyPrompt prompt, const KeyContact::Target &target, QByteArray secret,
                         const WithKey &next)
{
    m_keyPrompt = prompt;
    m_keyTarget = target;
    if (!secret.isEmpty())
        holdSecret(std::move(secret));
    m_withKey = next;
    emit keyPromptChanged();
}

void Vault::promptToSave(KeyPrompt prompt)
{
    promptForKey(prompt, KeyContact::Target{QString(), QByteArray(), openKeySlot(), true},
                 QByteArray(), [this](QByteArray, AnsweredFile file) {
                     m_savePrompted = true;
                     startSave(std::move(file.request));
                 });
}

void Vault::waitForKey()
{
    enforceSecretDeadline();
    if (!m_withKey || m_keyContact.state() != KeyContact::Idle)
        return;
    setKeyProblem(NoError);
    m_keyContact.start(m_keyTarget,
                       [this](int status, CoreKeyRequest request, const QByteArray &data) {
                           onKeyAnswered(status, std::move(request), data);
                       });
}

void Vault::pauseWaitingForKey()
{
    if (m_keyPrompt == NoKeyPrompt)
        return;
    m_keyContact.cancel();
    setKeyProblem(NoError);
}

void Vault::onKeyAnswered(int status, CoreKeyRequest request, const QByteArray &data)
{
    enforceSecretDeadline();
    if (!m_withKey)
        return;
    if (status != SV_OK && m_state == Unlocking && !isKeyProblem(status)) {
        dropKey();
        setError(errorFor(status));
        setState(Locked);
        return;
    }
    if (status != SV_OK) {
        setKeyProblem(errorFor(status));
        return;
    }
    const WithKey next = m_withKey;
    const bool locksAfterwards = m_keyPrompt == KeyToLock;
    QByteArray secret = std::move(m_keySecret);
    const bool prompted = dropKey();
    if (locksAfterwards)
        setPendingLock(PendingLock::Requested);
    // The next step starts before listeners hear that the prompt is over, or
    // they would find an idle vault with a change that is not saved.
    next(std::move(secret), AnsweredFile{std::move(request), data});
    if (!prompted)
        return;
    emit keyPromptChanged();
    if (!busy())
        resumePending();
}

void Vault::cancelKey()
{
    if (m_state == Unlocking && m_withKey) {
        dropKey();
        ++m_attempt;
        setState(Locked);
        return;
    }
    const KeyPrompt prompt = m_keyPrompt;
    if (!dropKey())
        return;
    switch (prompt) {
    case KeyToSave:
    case KeyToLock:
        m_savePutOff = true;
        setError(KeyNeeded);
        emit saveFailed();
        break;
    case KeyToMergeFile:
        emit mergeFailed(KeyNeeded);
        break;
    case KeyToSync:
        emit syncMergeFailed(KeyNeeded);
        break;
    case NoKeyPrompt:
        break;
    }
    emit keyPromptChanged();
    resumePending();
}

// A hidden app must not hold NFC. The prompts leave that to their page.
void Vault::onApplicationStateChanged(Qt::ApplicationState state)
{
    if (state != Qt::ApplicationActive && m_state == Unlocking)
        cancelKey();
}

void Vault::onAboutToQuit()
{
    // A running save still finishes.
    lock();
}

bool Vault::dropKey()
{
    const bool prompted = m_keyPrompt != NoKeyPrompt;
    m_keyPrompt = NoKeyPrompt;
    m_keyTarget = KeyContact::Target();
    m_withKey = nullptr;
    secureWipe(m_keySecret);
    m_secretWatchdog.stop();
    m_keyContact.cancel();
    setKeyProblem(NoError);
    return prompted;
}

bool Vault::quickUnlockReady() const
{
    return m_quickUnlock.ready();
}

int Vault::quickUnlockHours() const
{
    return static_cast<int>(sv_database_quick_unlock_hours(m_database.get()));
}

bool Vault::loadingQuickUnlock() const
{
    return m_loadingQuickUnlock;
}

bool Vault::locking() const
{
    return m_pendingLock != PendingLock::None;
}

bool Vault::canSetPin()
{
    const SvDatabase *handle = database();
    const QByteArray none;
    return handle
        && !(sv_database_uses_hardware_key(handle)
             && sv_database_has_credentials(handle, bytePointer(none), 0, bytePointer(none), 0));
}

bool Vault::isAcceptablePin(const QString &pin) const
{
    QByteArray bytes = pin.toUtf8();
    const bool acceptable = sv_pin_acceptable(bytePointer(bytes),
                                              static_cast<size_t>(bytes.size()));
    secureWipe(bytes);
    return acceptable;
}

void Vault::unlockWithPin(const QString &pin)
{
    // An incomplete PIN is a slip and does not cost the attempt.
    if (m_state != Locked || pin.length() < MinPinLength)
        return;
    if (m_quickUnlock.ready() && m_quickUnlock.usesHardwareKey()) {
        const QString path = Databases::databasePath(m_databaseName);
        const int attempt = startUnlocking(m_databaseName, UnlockWith::Pin);
        unlockWithKey(path, openKeySlot(), false, pin.toUtf8(),
                      [this, attempt, path](QByteArray secret, AnsweredFile file) {
                          CoreTicket ticket = m_quickUnlock.take();
                          if (!ticket) {
                              // It expired while the phone waited for the key.
                              secureWipe(secret);
                              setState(Locked);
                              return;
                          }
                          QThreadPool::globalInstance()->start(new PinUnlockTask(
                              this, m_unlockCancelled, attempt, path, std::move(ticket),
                              std::move(secret), std::move(file)));
                      });
        return;
    }
    CoreTicket ticket = m_quickUnlock.take();
    if (!ticket)
        return;
    const int attempt = startUnlocking(m_databaseName, UnlockWith::Pin);
    QThreadPool::globalInstance()->start(
        new PinUnlockTask(this, m_unlockCancelled, attempt,
                          Databases::databasePath(m_databaseName), std::move(ticket),
                          pin.toUtf8()));
}

bool Vault::isMasterPassword(const QString &password)
{
    const SvDatabase *handle = database();
    QByteArray keyFile;
    if (!handle
        || (Databases::hasKeyFile(m_databaseName)
            && readBoundedFile(Databases::keyFilePath(m_databaseName), MaxKeyFileBytes, keyFile)
                   != SV_OK))
        return false;
    QByteArray bytes = password.toUtf8();
    const bool correct = sv_database_has_credentials(
        handle, bytePointer(bytes), static_cast<size_t>(bytes.size()), bytePointer(keyFile),
        static_cast<size_t>(keyFile.size()));
    secureWipe(bytes);
    secureWipe(keyFile);
    return correct;
}

bool Vault::setPin(const QString &pin, int hours, const QString &masterPassword)
{
    if (busy() || m_loadingQuickUnlock || !isMasterPassword(masterPassword))
        return false;
    m_passwordEnteredMs = bootTimeMs();
    Databases::setUnsavedChanges(m_databaseName, true);
    // Deriving the PIN and writing it are one save: edits and locks wait.
    setSaving(true);
    QThreadPool::globalInstance()->start(new PinTask(this, m_attempt, m_database.get(),
                                                     pin.toUtf8(), static_cast<uint32_t>(hours)));
    return true;
}

void Vault::onPinDerived(int attempt, int status, qulonglong handle)
{
    CoreQuickUnlock quickUnlock(reinterpret_cast<SvQuickUnlock *>(handle));
    if (attempt == m_attempt && m_state == Unlocked) {
        if (status == SV_OK)
            status = sv_database_enable_quick_unlock(m_database.get(), quickUnlock.release());
        if (status == SV_OK) {
            setDirty(true);
            if (!usesHardwareKey()) {
                startSave();
                emit contentChanged();
                return;
            }
            if (!m_savePutOff && m_pendingLock == PendingLock::None)
                promptToSave(KeyToSave);
            emit contentChanged();
        } else {
            if (!m_dirty)
                Databases::setUnsavedChanges(m_databaseName, false);
            emit setPinFailed();
        }
    }
    setSaving(false);
    resumePending();
}

bool Vault::setQuickUnlockHours(int hours, const QString &masterPassword)
{
    const bool longer = hours > quickUnlockHours();
    if (longer && !isMasterPassword(masterPassword))
        return false;
    const bool stored = change([&](SvDatabase *database, int64_t, bool &changed) {
        changed = true;
        return sv_database_set_quick_unlock_hours(database, static_cast<uint32_t>(hours));
    });
    if (stored && longer)
        m_passwordEnteredMs = bootTimeMs();
    return stored;
}

bool Vault::disableQuickUnlock()
{
    return !m_loadingQuickUnlock && change([&](SvDatabase *database, int64_t, bool &changed) {
        return sv_database_disable_quick_unlock(database, &changed);
    });
}

void Vault::loadQuickUnlock()
{
    SvStoredQuickUnlock *stored = nullptr;
    if (sv_database_stored_quick_unlock(m_database.get(), &stored) != SV_OK)
        return;
    m_loadingQuickUnlock = true;
    emit quickUnlockChanged();
    QThreadPool::globalInstance()->start(
        new QuickUnlockTask(this, m_attempt, CoreStoredQuickUnlock(stored)));
}

void Vault::onQuickUnlockLoaded(int attempt, int status, qulonglong handle)
{
    m_loadedQuickUnlock.reset(new LoadedQuickUnlock{
        attempt, status, CoreQuickUnlock(reinterpret_cast<SvQuickUnlock *>(handle))});
    resumePending();
}

void Vault::finishLoadingQuickUnlock()
{
    if (!m_loadedQuickUnlock || busy())
        return;
    const std::unique_ptr<LoadedQuickUnlock> loaded = std::move(m_loadedQuickUnlock);
    m_loadingQuickUnlock = false;
    if (loaded->attempt == m_attempt && m_database) {
        bool removed = false;
        if (loaded->status == SV_OK)
            sv_database_use_quick_unlock(m_database.get(), loaded->quickUnlock.release());
        else if (loaded->status == SV_NOT_FOUND)
            // Sealed with an earlier password or key derivation, which may
            // be easier to guess against than the file's.
            sv_database_disable_quick_unlock(m_database.get(), &removed);
        // Not a change the user made: it waits for the next save instead of
        // asking for the hardware key, and is redone when it gets lost.
        if (removed && usesHardwareKey())
            emit contentChanged();
        else if (removed)
            commitChange();
    }
    emit quickUnlockChanged();
}

void Vault::holdTicket()
{
    // Changes that this lock discards may be to the PIN: the file still has
    // the previous one.
    if (m_dirty)
        return;
    m_pinDeadlineMs = m_passwordEnteredMs + quickUnlockHours() * HourMs;
    SvTicket *ticket = nullptr;
    if (bootTimeMs() < m_pinDeadlineMs && sv_ticket_issue(m_database.get(), &ticket) == SV_OK)
        m_quickUnlock.hold(CoreTicket(ticket), m_pinDeadlineMs);
}

void Vault::addDatabase(const QString &name, const QString &password, int kdfLevel,
                        int hardwareKeySlot)
{
    if (m_state != Locked || m_sourcePath.isEmpty() || !Databases::isValidName(name)
        || !isKdfLevel(kdfLevel) || !isKeySlot(hardwareKeySlot))
        return;
    QStringList sources(m_sourcePath);
    if (!m_sourceKeyFilePath.isEmpty())
        sources.append(m_sourceKeyFilePath);
    const int attempt = startUnlocking(name, UnlockWith::MasterPassword, sources);
    const WithKey add = [this, attempt, name, kdfLevel, hardwareKeySlot](QByteArray secret,
                                                                         AnsweredFile file) {
        QThreadPool::globalInstance()->start(
            new AddTask(this, m_unlockCancelled, attempt, m_sourcePath, m_sourceKeyFilePath, name,
                        std::move(secret), static_cast<uint32_t>(kdfLevel), hardwareKeySlot,
                        std::move(file)));
    };
    if (hardwareKeySlot == 0)
        add(password.toUtf8(), AnsweredFile());
    else
        unlockWithKey(m_sourcePath, hardwareKeySlot, true, password.toUtf8(), add);
}

void Vault::createDatabase(const QString &name, const QString &password, int kdfLevel)
{
    if (m_state != Locked || !Databases::isValidName(name) || password.isEmpty()
        || !isKdfLevel(kdfLevel))
        return;
    const int attempt = startUnlocking(name, UnlockWith::MasterPassword);
    QThreadPool::globalInstance()->start(new CreateTask(this, m_unlockCancelled, attempt, name,
                                                        password.toUtf8(),
                                                        static_cast<uint32_t>(kdfLevel)));
}

int Vault::startUnlocking(const QString &name, UnlockWith secret, const QStringList &sources)
{
    m_unlockingName = name;
    m_unlockingSources = sources;
    m_unlockingWithPin = secret == UnlockWith::Pin;
    if (!m_unlockingWithPin) {
        // Not when the unlock is done: the phone may sleep during it.
        m_passwordEnteredMs = bootTimeMs();
        m_quickUnlock.clear();
    }
    setError(NoError);
    setState(Unlocking);
    return ++m_attempt;
}

void Vault::onUnlockFinished(int attempt, int status, qulonglong handle, const QByteArray &digest,
                             bool opened)
{
    CoreDatabase database(reinterpret_cast<SvDatabase *>(handle));
    if (m_state != Unlocking || attempt != m_attempt)
        return;
    if (status != SV_OK) {
        setError(m_unlockingWithPin && status == SV_INVALID_CREDENTIALS ? WrongPin
                                                                        : errorFor(status));
        setState(Locked);
        return;
    }
    if (m_unlockingWithPin && bootTimeMs() >= m_pinDeadlineMs) {
        // The phone may have slept during the unlock.
        setState(Locked);
        return;
    }
    m_database = std::move(database);
    m_fileDigest = digest;
    m_openedDigest = opened ? digest : QByteArray();
    if (m_databaseName != m_unlockingName) {
        m_databaseName = m_unlockingName;
        emit databaseNameChanged();
    }
    // The unlock page has said by now what was lost.
    Databases::setUnsavedChanges(m_databaseName, false);
    // An added database is stored now; a pending add is abandoned once
    // another database opens.
    clearSource();
    setAddedOriginals(m_unlockingSources);
    saveSettings();
    loadQuickUnlock();
    setState(Unlocked);
    m_autoLock.start();
}

void Vault::lock()
{
    m_autoLock.stop();
    m_clipboard.clear();
    const bool prompted = dropKey();
    // What waited for the prompt may start a save that the lock waits for.
    if (prompted)
        finishLoadingQuickUnlock();
    if (lockHasToWait()) {
        // The task still reads the handle, or loads what the PIN needs
        // after this lock; its result handler locks. A report gives way to
        // the lock at its next entry.
        cancelPasswordReport();
        if (m_pendingLock != PendingLock::Automatic)
            setPendingLock(PendingLock::Discarding);
        if (prompted)
            emit keyPromptChanged();
        return;
    }
    ++m_attempt;
    if (m_state == Unlocking) {
        setState(Locked);
        return;
    }
    if (!m_database)
        return;
    holdTicket();
    m_database.reset();
    m_fileDigest.clear();
    m_openedDigest.clear();
    setAddedOriginals(QStringList());
    m_mergedPath.clear();
    // An earlier save error no longer applies; changes it kept from being
    // written are gone now, which the unlock page reports, unless the user
    // chose that.
    const bool lost = (m_dirty || !m_waitingChanges.isEmpty()) && !m_discardConfirmed;
    if (lost || m_discardConfirmed)
        Databases::setUnsavedChanges(m_databaseName, lost);
    setError(lost ? ChangesDiscarded : NoError);
    m_discardConfirmed = false;
    m_waitingChanges.clear();
    m_savePutOff = false;
    setDirty(false);
    setState(Locked);
    if (prompted)
        emit keyPromptChanged();
}

void Vault::discardAndLock()
{
    if (m_keyPrompt != KeyToLock)
        return;
    m_discardConfirmed = true;
    lock();
}

void Vault::requestLock()
{
    if (m_state != Unlocked) {
        lock();
        return;
    }
    if (m_pendingLock != PendingLock::None || m_keyPrompt == KeyToLock)
        return;
    m_clipboard.clear();
    if (m_keyPrompt == KeyToSave) {
        // The same contact serves both.
        m_keyPrompt = KeyToLock;
        emit keyPromptChanged();
    } else if (m_keyPrompt != NoKeyPrompt || lockHasToWait()) {
        // Comes back here once nothing runs any more.
        setPendingLock(PendingLock::Requested);
        cancelPasswordReport();
        cancelKey();
    } else if (m_dirty && usesHardwareKey()) {
        promptToSave(KeyToLock);
    } else {
        lock();
    }
}

void Vault::cancelPendingUnlock()
{
    m_unlockCancelled->store(true);
    m_unlockCancelled = std::make_shared<std::atomic_bool>(false);
    ++m_attempt;
}

void Vault::clearError()
{
    setError(NoError);
}

void Vault::lockAutomatically()
{
    if (m_state != Unlocked)
        return;
    lock();
    if (m_state == Locked)
        emit lockedAutomatically();
    else
        setPendingLock(PendingLock::Automatic);
}

void Vault::enforceDeadlines()
{
    m_clipboard.enforceDeadline();
    m_autoLock.check();
}

QVariantList Vault::fields(const QString &entryId, int version)
{
    QVariantList result;
    const QByteArray uuid = itemUuid(entryId);
    const SvDatabase *handle = database();
    SvFieldList *found = nullptr;
    if (!handle || uuid.isEmpty()
        || sv_database_fields(handle, bytePointer(uuid), version, &found) != SV_OK)
        return result;
    const CoreFieldList fields(found);
    for (size_t index = 0; index < sv_field_list_length(fields.get()); ++index) {
        SvString key = emptyCoreString();
        if (sv_field_list_key(fields.get(), index, &key) != SV_OK)
            continue;
        const QString name = takeCoreString(key);
        QVariantMap field;
        field.insert(QStringLiteral("key"), name);
        field.insert(QStringLiteral("protected"), sv_field_list_is_protected(fields.get(), index)
                                                      || isOneTimePasswordSecret(name));
        result.append(field);
    }
    return result;
}

QString Vault::fieldValue(const QString &entryId, const QString &key, int version)
{
    return database() ? readField(entryId, key, version) : QString();
}

QString Vault::readField(const QString &entryId, const QString &key, int version) const
{
    const QByteArray uuid = itemUuid(entryId);
    const QByteArray keyBytes = key.toUtf8();
    SvString value = emptyCoreString();
    if (!m_database || uuid.isEmpty()
        || sv_database_field_value(m_database.get(), bytePointer(uuid), version,
                                   bytePointer(keyBytes), static_cast<size_t>(keyBytes.size()),
                                   &value)
            != SV_OK)
        return QString();
    return takeCoreString(value);
}

bool Vault::copyField(const QString &entryId, const QString &key, int version)
{
    const QString value = fieldValue(entryId, key, version);
    if (value.isEmpty())
        return false;
    // The guard compares against the core's value instead of keeping a copy
    // or hash; edits pin the value first, and lock() clears the clipboard
    // before it frees the database.
    m_clipboard.copy(value, [this, entryId, key, version] {
        return readField(entryId, key, version);
    });
    return true;
}

int Vault::historyLength(const QString &entryId)
{
    const QByteArray uuid = itemUuid(entryId);
    const SvDatabase *handle = database();
    size_t length = 0;
    if (!handle || uuid.isEmpty()
        || sv_database_history_length(handle, bytePointer(uuid), &length) != SV_OK)
        return 0;
    return static_cast<int>(length);
}

QVariantList Vault::history(const QString &entryId)
{
    QVariantList result;
    const QByteArray uuid = itemUuid(entryId);
    const SvDatabase *handle = database();
    size_t length = 0;
    if (!handle || uuid.isEmpty()
        || sv_database_history_length(handle, bytePointer(uuid), &length) != SV_OK)
        return result;
    for (size_t index = length; index-- > 0;) {
        const int version = static_cast<int>(index);
        int64_t modified = 0;
        if (sv_database_modification_time(handle, bytePointer(uuid), version, &modified) != SV_OK)
            continue;
        QVariantMap item;
        item.insert(QStringLiteral("version"), version);
        item.insert(QStringLiteral("modified"),
                    QDateTime::fromMSecsSinceEpoch(static_cast<qint64>(modified) * 1000));
        item.insert(QStringLiteral("title"), readField(entryId, QStringLiteral("Title"), version));
        item.insert(QStringLiteral("userName"),
                    readField(entryId, QStringLiteral("UserName"), version));
        result.append(item);
    }
    return result;
}

bool Vault::addEntry(const QString &groupId, const QVariantMap &fields)
{
    const QByteArray group = itemUuid(groupId);
    const auto coreFields = std::make_shared<const CoreFields>(fields);
    return changeWhenFree([=](SvDatabase *database, int64_t now, bool &changed) {
        changed = true;
        QByteArray uuid(SV_UUID_LENGTH, Qt::Uninitialized);
        return sv_database_add_entry(database, uuidOrRoot(group),
                                     coreFields->data(), coreFields->count(), now,
                                     reinterpret_cast<uint8_t *>(uuid.data()));
    });
}

bool Vault::updateEntry(const QString &entryId, const QVariantMap &fields)
{
    const QByteArray uuid = itemUuid(entryId);
    const auto coreFields = std::make_shared<const CoreFields>(fields);
    return !uuid.isEmpty() && changeWhenFree([=](SvDatabase *database, int64_t now, bool &changed) {
        return sv_database_update_entry(database, bytePointer(uuid), coreFields->data(),
                                        coreFields->count(), now, &changed);
    });
}

bool Vault::addImport(const SvImport *import, int &added, int &updated)
{
    return change([&](SvDatabase *database, int64_t now, bool &changed) {
        size_t addedEntries = 0;
        size_t updatedEntries = 0;
        const int status = sv_database_import(database, import, now, &addedEntries,
                                              &updatedEntries);
        added = static_cast<int>(addedEntries);
        updated = static_cast<int>(updatedEntries);
        changed = added > 0 || updated > 0;
        return status;
    });
}

bool Vault::addGroup(const QString &parentId, const QString &name)
{
    const QByteArray parent = itemUuid(parentId);
    const QByteArray nameBytes = name.toUtf8();
    return changeWhenFree([=](SvDatabase *database, int64_t now, bool &changed) {
        changed = true;
        QByteArray uuid(SV_UUID_LENGTH, Qt::Uninitialized);
        return sv_database_add_group(database, uuidOrRoot(parent),
                                     bytePointer(nameBytes), static_cast<size_t>(nameBytes.size()),
                                     now, reinterpret_cast<uint8_t *>(uuid.data()));
    });
}

bool Vault::inRecycleBin(const QString &itemId)
{
    const QByteArray uuid = itemUuid(itemId);
    bool inside = false;
    return !uuid.isEmpty() && database()
        && sv_database_in_recycle_bin(m_database.get(), bytePointer(uuid), &inside) == SV_OK && inside;
}

Vault::MoveResult Vault::moveEntry(const QString &entryId, const QString &groupId)
{
    const QByteArray uuid = itemUuid(entryId);
    const QByteArray group = itemUuid(groupId);
    if (uuid.isEmpty() || group.isEmpty())
        return MoveRefused;
    return move([&](SvDatabase *database, int64_t now, bool &changed) {
        return sv_database_move_entry(database, bytePointer(uuid), bytePointer(group), now,
                                      &changed);
    });
}

bool Vault::setExcludedFromReports(const QString &entryId, bool excluded)
{
    const QByteArray uuid = itemUuid(entryId);
    return !uuid.isEmpty() && change([&](SvDatabase *database, int64_t now, bool &changed) {
        return sv_database_set_excluded_from_reports(database, bytePointer(uuid), excluded, now,
                                                     &changed);
    });
}

bool Vault::renameGroup(const QString &groupId, const QString &name)
{
    const QByteArray uuid = itemUuid(groupId);
    const QByteArray nameBytes = name.toUtf8();
    return !uuid.isEmpty() && changeWhenFree([=](SvDatabase *database, int64_t now, bool &changed) {
        return sv_database_rename_group(database, bytePointer(uuid), bytePointer(nameBytes),
                                        static_cast<size_t>(nameBytes.size()), now, &changed);
    });
}

Vault::MoveResult Vault::moveGroup(const QString &groupId, const QString &parentId)
{
    const QByteArray uuid = itemUuid(groupId);
    const QByteArray parent = itemUuid(parentId);
    if (uuid.isEmpty() || parent.isEmpty())
        return MoveRefused;
    return move([&](SvDatabase *database, int64_t now, bool &changed) {
        return sv_database_move_group(database, bytePointer(uuid), bytePointer(parent), now,
                                      &changed);
    });
}

Vault::MoveResult Vault::move(const Edit &edit)
{
    bool moved = false;
    const bool done = change([&](SvDatabase *database, int64_t now, bool &changed) {
        const int status = edit(database, now, changed);
        moved = changed;
        return status;
    });
    return !done ? MoveRefused : moved ? Moved : AlreadyThere;
}

bool Vault::restore(const QString &itemId)
{
    const QByteArray uuid = itemUuid(itemId);
    return !uuid.isEmpty() && change([&](SvDatabase *database, int64_t now, bool &changed) {
        changed = true;
        return sv_database_restore(database, bytePointer(uuid), now);
    });
}

bool Vault::emptyRecycleBin()
{
    return changeWhenFree([](SvDatabase *database, int64_t now, bool &changed) {
        return sv_database_empty_recycle_bin(database, now, &changed);
    });
}

QString Vault::recycleBinId()
{
    QByteArray uuid(SV_UUID_LENGTH, Qt::Uninitialized);
    const SvDatabase *handle = database();
    if (!handle || sv_database_recycle_bin(handle, reinterpret_cast<uint8_t *>(uuid.data())) != SV_OK)
        return QString();
    return QString::fromLatin1(uuid.toHex());
}

bool Vault::deletesPermanently(const QString &itemId)
{
    const QByteArray uuid = itemUuid(itemId);
    bool permanent = false;
    return !uuid.isEmpty() && database()
        && sv_database_delete_is_permanent(m_database.get(), bytePointer(uuid), &permanent) == SV_OK
        && permanent;
}

bool Vault::deleteItem(const QString &itemId)
{
    const QByteArray uuid = itemUuid(itemId);
    return !uuid.isEmpty() && changeWhenFree([=](SvDatabase *database, int64_t now, bool &changed) {
        changed = true;
        bool permanent = false;
        return sv_database_delete_item(database, bytePointer(uuid), now, &permanent);
    });
}

bool Vault::change(const Edit &edit)
{
    if (busy() || !database())
        return false;
    m_clipboard.keepCopiedValue();
    bool changed = false;
    if (edit(m_database.get(), unixSeconds(), changed) != SV_OK)
        return false;
    if (changed)
        commitChange();
    return true;
}

bool Vault::changeWhenFree(const Edit &edit)
{
    // Never overtakes an earlier change that still waits.
    if (m_state != Unlocked || (!busy() && m_waitingChanges.isEmpty()))
        return change(edit);
    Databases::setUnsavedChanges(m_databaseName, true);
    m_waitingChanges.append(edit);
    return true;
}

void Vault::makeWaitingChanges()
{
    if (m_waitingChanges.isEmpty() || busy())
        return;
    // A deadline that passed meanwhile wins, and the lock says what is lost.
    enforceDeadlines();
    while (!m_waitingChanges.isEmpty() && !busy() && m_pendingLock == PendingLock::None) {
        if (!change(m_waitingChanges.takeFirst()))
            emit changeFailed();
    }
    // Those that failed or changed nothing leave nothing to save.
    if (m_state == Unlocked && m_waitingChanges.isEmpty() && !m_dirty)
        Databases::setUnsavedChanges(m_databaseName, false);
}

void Vault::commitChange(CoreKeyRequest request)
{
    setDirty(true);
    // The save starts first: a listener may start a password report, and the
    // vault would then be too busy to save.
    if (request)
        startSave(std::move(request));
    else if (!m_savePutOff)
        save();
    emit contentChanged();
}

void Vault::save()
{
    if (m_state != Unlocked || busy() || !m_dirty)
        return;
    if (usesHardwareKey())
        promptToSave(KeyToSave);
    else
        startSave();
}

void Vault::startSave(CoreKeyRequest request)
{
    setSaving(true);
    QThreadPool::globalInstance()->start(
        new SaveTask(this, m_attempt, m_database.get(), Databases::databasePath(m_databaseName),
                     m_fileDigest, m_openedDigest, std::move(request)));
}

void Vault::onSaveFinished(int attempt, int status, const QByteArray &digest,
                           bool replacedChangedFile)
{
    // Also when the app closes and the vault no longer waits for this.
    if (status != SV_OK || m_waitingChanges.isEmpty())
        Databases::setUnsavedChanges(m_databaseName, status != SV_OK);
    if (status == SV_OK) {
        m_fileDigest = digest;
        setDirty(false);
    }
    if (attempt == m_attempt && m_state == Unlocked) {
        if (status == SV_OK) {
            m_savePutOff = false;
            emit saved();
            if (replacedChangedFile)
                emit savedOverChangedFile();
        } else if (status == SV_INVALID_CREDENTIALS
                   && (m_pendingLock == PendingLock::None
                       || m_pendingLock == PendingLock::Requested)) {
            // Another key answered. After a merge that is no mistake: the
            // file may have its own.
            promptToSave(KeyToSave);
            if (m_savePrompted)
                setKeyProblem(OtherKey);
        } else {
            m_savePutOff = usesHardwareKey();
            setError(errorFor(status));
            emit saveFailed();
        }
    }
    m_savePrompted = false;
    // After the result is applied: the end of a save lets a pending import
    // merge, which starts the next save against the new digest.
    setSaving(false);
    resumePending();
}

bool Vault::mergeFile(const QString &path)
{
    if (busy() || path.isEmpty() || !database())
        return false;
    prepareFileMerge(path);
    startMerge(new MergeTask(this, m_attempt, m_database.get(), path));
    return true;
}

bool Vault::mergeData(const QByteArray &data)
{
    if (busy() || !database())
        return false;
    m_mergeForSync = true;
    m_mergeData = data;
    startMerge(new MergeTask(this, m_attempt, m_database.get(), AnsweredFile{nullptr, data}));
    return true;
}

QByteArray Vault::fileDigest() const
{
    return m_fileDigest;
}

QByteArray Vault::syncSetting(uint32_t setting)
{
    const SvDatabase *handle = database();
    SvString value = emptyCoreString();
    if (!handle || sv_database_sync_setting(handle, setting, &value) != SV_OK)
        return QByteArray();
    return takeCoreBytes(value);
}

bool Vault::storeSyncSettings(const QString &server, const QString &loginName,
                              const QByteArray &appPassword, const QString &path,
                              const QByteArray &certificate)
{
    const QByteArray serverText = server.toUtf8();
    const QByteArray loginText = loginName.toUtf8();
    const QByteArray pathText = path.toUtf8();
    return change([&](SvDatabase *database, int64_t now, bool &changed) {
        uint8_t uuid[SV_UUID_LENGTH];
        changed = true;
        return sv_database_set_sync_settings(
            database, bytePointer(serverText), static_cast<size_t>(serverText.size()),
            bytePointer(loginText), static_cast<size_t>(loginText.size()),
            bytePointer(appPassword), static_cast<size_t>(appPassword.size()),
            bytePointer(pathText), static_cast<size_t>(pathText.size()),
            bytePointer(certificate), static_cast<size_t>(certificate.size()), now, uuid);
    });
}

bool Vault::mergeFileWith(const QString &path, const QString &password,
                          const QString &keyFilePath, bool useStoredKeyFile,
                          int hardwareKeySlot)
{
    const QString keyFile = useStoredKeyFile && Databases::hasKeyFile(m_databaseName)
        ? Databases::keyFilePath(m_databaseName) : keyFilePath;
    if (busy() || path.isEmpty() || !database() || !isKeySlot(hardwareKeySlot)
        || (password.isEmpty() && keyFile.isEmpty() && hardwareKeySlot == 0))
        return false;
    prepareFileMerge(path);
    const WithKey merge = [this, path, keyFile](QByteArray secret, AnsweredFile file) {
        startMerge(new MergeTask(this, m_attempt, path, std::move(secret), keyFile,
                                 std::move(file)));
    };
    if (hardwareKeySlot == 0)
        merge(password.toUtf8(), AnsweredFile());
    else
        promptForKey(KeyToMergeFile,
                     KeyContact::Target{path, QByteArray(), hardwareKeySlot, usesHardwareKey()},
                     password.toUtf8(), merge);
    return true;
}

void Vault::prepareFileMerge(const QString &path)
{
    m_mergeForSync = false;
    m_mergePath = path;
    m_mergedPath.clear();
}

void Vault::startMerge(MergeTask *task)
{
    setMerging(true);
    QThreadPool::globalInstance()->start(task);
}

void Vault::onMergeOpened(int attempt, int status, qulonglong handle, qulonglong keyRequest)
{
    CoreDatabase source(reinterpret_cast<SvDatabase *>(handle));
    CoreKeyRequest request(reinterpret_cast<SvKeyRequest *>(keyRequest));
    const bool forSync = m_mergeForSync;
    // A lock requested meanwhile wins over the merge.
    const bool wanted = attempt == m_attempt && m_state == Unlocked
        && m_pendingLock == PendingLock::None;
    const QByteArray download = std::move(m_mergeData);
    m_mergeData.clear();
    if (wanted && status == SV_KEY_REQUIRED) {
        const KeyContact::Target target{forSync ? QString() : m_mergePath, download,
                                        openKeySlot(), true};
        promptForKey(forSync ? KeyToSync : KeyToMergeFile, target, QByteArray(),
                     [this](QByteArray, AnsweredFile file) {
                         startMerge(new MergeTask(this, m_attempt, m_database.get(),
                                                  std::move(file)));
                     });
        setMerging(false);
        resumePending();
        return;
    }
    SvMergeChanges changes{0, 0, 0, 0, false};
    if (wanted && status == SV_OK) {
        m_clipboard.keepCopiedValue();
        status = sv_database_merge(m_database.get(), source.get(), &changes);
    }
    source.reset();
    const bool changed = changes.added || changes.modified || changes.moved || changes.deleted
        || changes.metadata;
    // The end of the merge is announced only after its save started and its
    // result was reported: a listener may start the next task at once, which
    // would read the database during the merge or keep the save from
    // starting.
    m_merging = false;
    if (wanted) {
        // The contact that opened the copy also saves what was put off.
        if (!usesHardwareKey())
            request.reset();
        if (changed || (request && m_dirty && status == SV_OK))
            commitChange(std::move(request));
        if (forSync)
            reportSyncMerge(status, changed);
        else
            reportFileMerge(status, changes);
    }
    emit mergingChanged();
    resumePending();
}

void Vault::reportSyncMerge(int status, bool changed)
{
    if (status == SV_OK)
        emit syncMergeFinished(changed);
    else
        emit syncMergeFailed(errorFor(status));
}

void Vault::reportFileMerge(int status, const SvMergeChanges &changes)
{
    if (status == SV_INVALID_CREDENTIALS) {
        emit mergeNeedsPassword();
    } else if (status != SV_OK) {
        emit mergeFailed(errorFor(status));
    } else {
        m_mergedPath = m_mergePath;
        emit mergeFinished(static_cast<int>(changes.added), static_cast<int>(changes.modified),
                           static_cast<int>(changes.moved), static_cast<int>(changes.deleted));
    }
}

bool Vault::startPasswordReport()
{
    if (m_state != Unlocked || busy() || !database())
        return false;
    m_reportCancelled = std::make_shared<std::atomic_bool>(false);
    setReporting(true);
    QThreadPool::globalInstance()->start(
        new ReportTask(this, m_attempt, m_database.get(), m_reportCancelled));
    return true;
}

void Vault::cancelPasswordReport()
{
    m_reportCancelled->store(true);
}

void Vault::onReportFinished(int attempt, int status, qulonglong handle)
{
    const CorePasswordReport report(reinterpret_cast<SvPasswordReport *>(handle));
    setReporting(false);
    // A lock requested meanwhile wins over the result.
    if (attempt == m_attempt && m_state == Unlocked && m_pendingLock == PendingLock::None) {
        if (status == SV_OK) {
            QVariantList entries;
            const size_t length = sv_password_report_length(report.get());
            for (size_t index = 0; index < length; ++index) {
                QVariantMap entry = reportItem(report.get(), index, sv_password_report_uuid,
                                               sv_password_report_text);
                if (entry.isEmpty())
                    continue;
                entry.insert(QStringLiteral("bits"), sv_password_report_bits(report.get(), index));
                entry.insert(QStringLiteral("quality"),
                             static_cast<int>(sv_password_report_quality(report.get(), index)));
                entry.insert(QStringLiteral("sharedWith"),
                             static_cast<int>(sv_password_report_shared_with(report.get(), index)));
                entries.append(entry);
            }
            QVariantList excluded;
            const size_t excludedLength = sv_password_report_excluded_length(report.get());
            for (size_t index = 0; index < excludedLength; ++index) {
                const QVariantMap entry = reportItem(report.get(), index,
                                                     sv_password_report_excluded_uuid,
                                                     sv_password_report_excluded_text);
                if (!entry.isEmpty())
                    excluded.append(entry);
            }
            emit passwordReportFinished(
                entries, static_cast<int>(sv_password_report_checked(report.get())), excluded);
        } else if (status != SV_CANCELLED) {
            emit passwordReportFailed();
        }
    }
    resumePending();
}

bool Vault::removeMergedFile()
{
    const bool removed = !m_mergedPath.isEmpty() && QFile::remove(m_mergedPath);
    m_mergedPath.clear();
    return removed;
}

void Vault::setPendingLock(PendingLock pending)
{
    if (m_pendingLock == pending)
        return;
    m_pendingLock = pending;
    emit lockingChanged();
}

void Vault::resumePending()
{
    finishLoadingQuickUnlock();
    if (m_pendingLock == PendingLock::None)
        makeWaitingChanges();
    // A save that a change, a merge or the loading started handles the lock
    // when it finishes.
    if (lockHasToWait())
        return;
    const PendingLock pending = m_pendingLock;
    setPendingLock(PendingLock::None);
    switch (pending) {
    case PendingLock::Automatic:
        lockAutomatically();
        break;
    case PendingLock::Discarding:
        lock();
        break;
    case PendingLock::Requested:
        makeWaitingChanges();
        requestLock();
        break;
    case PendingLock::None:
        // A deadline that passed during the save has no timer left.
        enforceDeadlines();
        break;
    }
}

QString Vault::generatePassword(int length, bool lower, bool upper, bool digits,
                                bool symbols) const
{
    const uint32_t classes = characterClass(lower, SV_CLASS_LOWER)
        | characterClass(upper, SV_CLASS_UPPER) | characterClass(digits, SV_CLASS_DIGITS)
        | characterClass(symbols, SV_CLASS_SYMBOLS);
    SvString password = emptyCoreString();
    if (length <= 0
        || sv_generate_password(static_cast<size_t>(length), classes, &password) != SV_OK)
        return QString();
    return takeCoreString(password);
}

void Vault::setState(State state)
{
    if (m_state == state)
        return;
    m_state = state;
    emit stateChanged();
}

void Vault::showLostChanges()
{
    setError(m_sourcePath.isEmpty() && Databases::hasUnsavedChanges(m_databaseName)
                 ? ChangesDiscarded : NoError);
}

void Vault::setError(Error error)
{
    if (m_error == error)
        return;
    m_error = error;
    emit errorChanged();
}

void Vault::setMerging(bool merging)
{
    if (m_merging == merging)
        return;
    m_merging = merging;
    emit mergingChanged();
}

void Vault::setReporting(bool reporting)
{
    if (m_reporting == reporting)
        return;
    m_reporting = reporting;
    emit reportingChanged();
}

void Vault::setSaving(bool saving)
{
    if (m_saving == saving)
        return;
    m_saving = saving;
    emit savingChanged();
}

void Vault::setDirty(bool dirty)
{
    if (m_dirty == dirty)
        return;
    m_dirty = dirty;
    // Noted before the save starts, so that the next start can also report a
    // change whose save was cut off. Only a finished save or a lock clears it.
    if (dirty)
        Databases::setUnsavedChanges(m_databaseName, true);
    emit dirtyChanged();
}

void Vault::setAddedOriginals(const QStringList &paths)
{
    if (m_addedOriginals == paths)
        return;
    m_addedOriginals = paths;
    emit addedOriginalsChanged();
}

void Vault::clearSource()
{
    if (!m_sourcePath.isEmpty()) {
        m_sourcePath.clear();
        m_sourceFromKdbx3 = false;
        emit sourcePathChanged();
    }
    if (!m_sourceKeyFilePath.isEmpty()) {
        m_sourceKeyFilePath.clear();
        emit sourceKeyFilePathChanged();
    }
}

void Vault::saveSettings() const
{
    QSettings settings(Databases::settingsPath(), QSettings::IniFormat);
    settings.setValue(QStringLiteral("databaseName"), m_databaseName);
    settings.remove(QStringLiteral("databasePath"));
    settings.remove(QStringLiteral("keyFilePath"));
}
