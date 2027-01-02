#include "vaulttasks.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QMetaObject>
#include <QMutex>

#include <cerrno>
#include <sys/stat.h>
#include <unistd.h>

#include "corebridge.h"
#include "databasefile.h"
#include "databases.h"
#include "estimator.h"
#include "keycontact.h"
#include "vault.h"
#include "wipedstack.h"

namespace {

// A database can be saved or merged while its quick unlock settings are
// opened. One key derivation at a time keeps the memory they need, up to
// 1 GiB, from adding up.
QMutex keyDerivation;
// Two tasks that both miss the device secret must not replace each other's.
QMutex deviceSecret;

// Only a file that is certainly gone: QFile::exists() is also false for a
// dangling link or when the check fails, and the settings would be removed.
bool isMissing(const QString &path)
{
    struct stat info;
    return ::lstat(QFile::encodeName(path).constData(), &info) != 0 && errno == ENOENT;
}

// Empty when there is none yet or it is damaged. The caller wipes secret.
int readDeviceSecret(QByteArray &secret)
{
    const QString path = Databases::deviceSecretPath();
    if (isMissing(path))
        return SV_OK;
    const int status = readBoundedFile(path, SV_DEVICE_SECRET_LENGTH, secret);
    if (status == SV_OK && secret.size() != SV_DEVICE_SECRET_LENGTH)
        secureWipe(secret);
    return status == StatusTooLarge ? SV_OK : status;
}

// As readDeviceSecret, but creates a missing or damaged one.
int readOrCreateDeviceSecret(QByteArray &secret)
{
    const QMutexLocker locker(&deviceSecret);
    int status = readDeviceSecret(secret);
    if (status != SV_OK || !secret.isEmpty())
        return status;
    const QString path = Databases::deviceSecretPath();
    // The first database that is added may need the secret before it is stored.
    if (!QDir().mkpath(QFileInfo(path).absolutePath())
        || (::unlink(QFile::encodeName(path).constData()) != 0 && errno != ENOENT))
        return StatusFileUnwritable;
    secret = QByteArray(SV_DEVICE_SECRET_LENGTH, '\0');
    status = sv_device_secret_new(reinterpret_cast<uint8_t *>(secret.data()));
    return status == SV_OK ? createNewFile(path, secret) : status;
}

int openWith(const QByteArray &data, const QByteArray &keyFile, const QByteArray &password,
             bool hasPassword, const SvKeyRequest *request, SvDatabase **database)
{
    if (request)
        return sv_database_open_with_key(
            bytePointer(data), static_cast<size_t>(data.size()), bytePointer(password),
            static_cast<size_t>(password.size()), hasPassword, bytePointer(keyFile),
            static_cast<size_t>(keyFile.size()), request, database);
    return sv_database_open(bytePointer(data), static_cast<size_t>(data.size()),
                            bytePointer(password), static_cast<size_t>(password.size()),
                            hasPassword, bytePointer(keyFile), static_cast<size_t>(keyFile.size()),
                            database);
}

// Reads the database, unless file already holds it with the answers of its
// hardware key.
int readUnlessAnswered(const QString &databasePath, AnsweredFile &file)
{
    return file.request ? SV_OK : readBoundedFile(databasePath, MaxDatabaseBytes, file.data);
}

// Reads the database and the key file, if there is one, and runs the KDF.
// The caller wipes keyFile.
int readAndOpen(const QString &databasePath, const QString &keyFilePath,
                const QByteArray &password, SvDatabase **database, AnsweredFile &file,
                QByteArray &keyFile)
{
    int status = readUnlessAnswered(databasePath, file);
    if (status == SV_OK && !keyFilePath.isEmpty()) {
        status = readBoundedFile(keyFilePath, MaxKeyFileBytes, keyFile);
        if (status == StatusTooLarge)
            status = StatusKeyFileTooLarge;
    }
    if (status != SV_OK)
        return status;
    // KDBX distinguishes "no password" from an empty one. Like KeePassXC,
    // an empty field means no password, and a failed attempt is retried
    // with an empty password.
    const SvKeyRequest *request = file.request.get();
    status = openWith(file.data, keyFile, password, !password.isEmpty(), request, database);
    if (status == SV_INVALID_CREDENTIALS && password.isEmpty())
        status = openWith(file.data, keyFile, password, true, request, database);
    return status;
}

// With a request the KDF seed is the one the hardware key answered for.
int saveWith(const SvDatabase *database, SvKeyRequest *request, SvBytes *file)
{
    return request ? sv_database_save_with_key(database, request, file)
                   : sv_database_save(database, file);
}

// Hands the unlocked handle to the vault, or frees it when the result is no
// longer wanted. A later save compares the file against digest to notice
// changes by other programs. opened: the stored file was unlocked as it is,
// not written from memory.
void deliver(Vault *vault, const std::atomic_bool &cancelled, int attempt, int status,
             CoreDatabase database, const QByteArray &digest, bool opened)
{
    if (status != SV_OK)
        database.reset();
    const bool delivered = !cancelled
        && QMetaObject::invokeMethod(vault, "onUnlockFinished", Qt::QueuedConnection,
                                     Q_ARG(int, attempt), Q_ARG(int, status),
                                     Q_ARG(qulonglong, reinterpret_cast<qulonglong>(database.get())),
                                     Q_ARG(QByteArray, status == SV_OK ? digest : QByteArray()),
                                     Q_ARG(bool, opened));
    if (delivered)
        database.release();
}

} // namespace

bool isKdbx3(const QByteArray &data)
{
    uint16_t major = 0;
    uint16_t minor = 0;
    return sv_kdbx_version(bytePointer(data), static_cast<size_t>(data.size()), &major, &minor)
            == SV_OK
        && major == 3;
}

KeyRequestTask::KeyRequestTask(KeyContact *contact, int run, const QString &path,
                               const QByteArray &data, bool forSave)
    : m_contact(contact)
    , m_run(run)
    , m_path(path)
    , m_data(data)
    , m_forSave(forSave)
{
}

void KeyRequestTask::run()
{
    SvKeyRequest *created = nullptr;
    QByteArray secret;
    int status = m_path.isEmpty() ? SV_OK : readBoundedFile(m_path, MaxDatabaseBytes, m_data);
    if (status == SV_OK && !m_path.isEmpty() && m_data.isEmpty())
        status = SV_NOT_KDBX;
    if (status == SV_OK)
        status = readOrCreateDeviceSecret(secret);
    if (status == SV_OK)
        status = sv_key_request_new(bytePointer(m_data), static_cast<size_t>(m_data.size()),
                                    bytePointer(secret), static_cast<size_t>(secret.size()),
                                    m_forSave, &created);
    secureWipe(secret);
    if (status == SV_UNSUPPORTED_FORMAT && isKdbx3(m_data))
        status = StatusKdbx3HardwareKey;
    CoreKeyRequest request(created);
    if (QMetaObject::invokeMethod(m_contact, "onRequestReady", Qt::QueuedConnection,
                                  Q_ARG(int, m_run), Q_ARG(int, status),
                                  Q_ARG(qulonglong, reinterpret_cast<qulonglong>(request.get())),
                                  Q_ARG(QByteArray, m_data)))
        request.release();
}

UnlockTask::UnlockTask(Vault *vault, std::shared_ptr<std::atomic_bool> cancelled, int attempt,
                       const QString &databasePath, const QString &keyFilePath,
                       QByteArray password, AnsweredFile answered)
    : m_vault(vault)
    , m_cancelled(std::move(cancelled))
    , m_attempt(attempt)
    , m_databasePath(databasePath)
    , m_keyFilePath(keyFilePath)
    , m_password(std::move(password))
    , m_answered(std::move(answered))
{
}

UnlockTask::~UnlockTask()
{
    secureWipe(m_password);
}

void UnlockTask::run()
{
    SvDatabase *opened = nullptr;
    QByteArray keyFile;
    int status = readAndOpen(m_databasePath, m_keyFilePath, m_password, &opened, m_answered,
                             keyFile);
    CoreDatabase database(opened);
    secureWipe(m_password);
    secureWipe(keyFile);
    m_answered.request.reset();
    deliver(m_vault, *m_cancelled, m_attempt, status, std::move(database),
            fileDigest(m_answered.data), true);
}

PinUnlockTask::PinUnlockTask(Vault *vault, std::shared_ptr<std::atomic_bool> cancelled,
                             int attempt, const QString &databasePath, CoreTicket ticket,
                             QByteArray pin, AnsweredFile answered)
    : m_vault(vault)
    , m_cancelled(std::move(cancelled))
    , m_attempt(attempt)
    , m_databasePath(databasePath)
    , m_ticket(std::move(ticket))
    , m_pin(std::move(pin))
    , m_answered(std::move(answered))
{
}

PinUnlockTask::~PinUnlockTask()
{
    secureWipe(m_pin);
}

void PinUnlockTask::run()
{
    SvDatabase *opened = nullptr;
    const QByteArray &data = m_answered.data;
    int status = readUnlessAnswered(m_databasePath, m_answered);
    if (status == SV_OK && m_answered.request)
        status = sv_ticket_open_with_key(m_ticket.release(), bytePointer(data),
                                         static_cast<size_t>(data.size()), bytePointer(m_pin),
                                         static_cast<size_t>(m_pin.size()),
                                         m_answered.request.get(), &opened);
    else if (status == SV_OK)
        status = sv_ticket_open(m_ticket.release(), bytePointer(data),
                                static_cast<size_t>(data.size()), bytePointer(m_pin),
                                static_cast<size_t>(m_pin.size()), &opened);
    CoreDatabase database(opened);
    secureWipe(m_pin);
    m_answered.request.reset();
    deliver(m_vault, *m_cancelled, m_attempt, status, std::move(database), fileDigest(data), true);
}

QuickUnlockTask::QuickUnlockTask(Vault *vault, int attempt, CoreStoredQuickUnlock stored)
    : m_vault(vault)
    , m_attempt(attempt)
    , m_stored(std::move(stored))
{
}

void QuickUnlockTask::run()
{
    SvQuickUnlock *opened = nullptr;
    QByteArray secret;
    int status = readDeviceSecret(secret);
    if (status == SV_OK) {
        const QMutexLocker locker(&keyDerivation);
        status = sv_stored_quick_unlock_open(m_stored.get(), bytePointer(secret),
                                             static_cast<size_t>(secret.size()), &opened);
    }
    secureWipe(secret);
    // Before the result, which may let the vault lock.
    m_stored.reset();
    CoreQuickUnlock quickUnlock(opened);
    if (QMetaObject::invokeMethod(m_vault, "onQuickUnlockLoaded", Qt::QueuedConnection,
                                  Q_ARG(int, m_attempt), Q_ARG(int, status),
                                  Q_ARG(qulonglong,
                                        reinterpret_cast<qulonglong>(quickUnlock.get()))))
        quickUnlock.release();
}

PinTask::PinTask(Vault *vault, int attempt, const SvDatabase *database, QByteArray pin,
                 uint32_t hours)
    : m_vault(vault)
    , m_attempt(attempt)
    , m_database(database)
    , m_pin(std::move(pin))
    , m_hours(hours)
{
}

PinTask::~PinTask()
{
    secureWipe(m_pin);
}

void PinTask::run()
{
    SvQuickUnlock *derived = nullptr;
    QByteArray secret;
    int status = readOrCreateDeviceSecret(secret);
    if (status == SV_OK)
        status = sv_quick_unlock_derive(m_database, bytePointer(m_pin),
                                        static_cast<size_t>(m_pin.size()), m_hours,
                                        bytePointer(secret), static_cast<size_t>(secret.size()),
                                        &derived);
    CoreQuickUnlock quickUnlock(derived);
    secureWipe(secret);
    secureWipe(m_pin);
    if (QMetaObject::invokeMethod(m_vault, "onPinDerived", Qt::QueuedConnection,
                                  Q_ARG(int, m_attempt), Q_ARG(int, status),
                                  Q_ARG(qulonglong,
                                        reinterpret_cast<qulonglong>(quickUnlock.get()))))
        quickUnlock.release();
}

SaveTask::SaveTask(Vault *vault, int attempt, const SvDatabase *database,
                   const QString &databasePath, const QByteArray &expectedDigest,
                   const QByteArray &openedDigest, CoreKeyRequest request)
    : m_vault(vault)
    , m_attempt(attempt)
    , m_database(database)
    , m_databasePath(databasePath)
    , m_expectedDigest(expectedDigest)
    , m_openedDigest(openedDigest)
    , m_request(std::move(request))
{
}

void SaveTask::run()
{
    CoreBytes file;
    int status;
    {
        const QMutexLocker locker(&keyDerivation);
        status = saveWith(m_database, m_request.get(), file.out());
    }
    m_request.reset();
    QByteArray digest;
    bool replacedChangedFile = false;
    if (status == SV_OK) {
        status = writeDatabaseFile(m_databasePath, file.view(), Databases::backupDirectory(),
                                   m_expectedDigest, m_openedDigest, replacedChangedFile);
        digest = fileDigest(file.view());
    }
    QMetaObject::invokeMethod(m_vault, "onSaveFinished", Qt::QueuedConnection,
                              Q_ARG(int, m_attempt), Q_ARG(int, status),
                              Q_ARG(QByteArray, digest), Q_ARG(bool, replacedChangedFile));
}

namespace {

struct ReportCall {
    const SvDatabase *database;
    std::atomic_bool *cancelled;
    SvPasswordReport *report;
    int status;
};

bool reportCancelled(void *context)
{
    return static_cast<std::atomic_bool *>(context)->load();
}

void runReport(void *context)
{
    auto *call = static_cast<ReportCall *>(context);
    call->status = sv_database_password_report(call->database, sv_estimate, reportCancelled,
                                               call->cancelled, &call->report);
}

} // namespace

ReportTask::ReportTask(Vault *vault, int attempt, const SvDatabase *database,
                       std::shared_ptr<std::atomic_bool> cancelled)
    : m_vault(vault)
    , m_attempt(attempt)
    , m_database(database)
    , m_cancelled(std::move(cancelled))
{
}

void ReportTask::run()
{
    ReportCall call{m_database, m_cancelled.get(), nullptr, SV_OK};
    // Without the stack that is wiped there is no report: passwords would
    // stay on this pool thread's stack.
    if (!sv_run_on_wiped_stack(runReport, &call))
        call.status = SV_LIMIT_EXCEEDED;
    QMetaObject::invokeMethod(m_vault, "onReportFinished", Qt::QueuedConnection,
                              Q_ARG(int, m_attempt), Q_ARG(int, call.status),
                              Q_ARG(qulonglong, reinterpret_cast<qulonglong>(call.report)));
}

MergeTask::MergeTask(Vault *vault, int attempt, const SvDatabase *database, const QString &path)
    : m_vault(vault)
    , m_attempt(attempt)
    , m_database(database)
    , m_path(path)
{
}

MergeTask::MergeTask(Vault *vault, int attempt, const SvDatabase *database, AnsweredFile file)
    : m_vault(vault)
    , m_attempt(attempt)
    , m_database(database)
    , m_answered(std::move(file))
{
}

MergeTask::MergeTask(Vault *vault, int attempt, const QString &path, QByteArray password,
                     const QString &keyFilePath, AnsweredFile answered)
    : m_vault(vault)
    , m_attempt(attempt)
    , m_database(nullptr)
    , m_path(path)
    , m_password(std::move(password))
    , m_keyFilePath(keyFilePath)
    , m_answered(std::move(answered))
{
}

MergeTask::~MergeTask()
{
    secureWipe(m_password);
}

void MergeTask::run()
{
    const QMutexLocker locker(&keyDerivation);
    SvDatabase *opened = nullptr;
    int status;
    if (m_database) {
        const QByteArray &data = m_answered.data;
        status = m_path.isEmpty() ? SV_OK : readUnlessAnswered(m_path, m_answered);
        if (status == SV_OK && m_answered.request)
            status = sv_database_open_like_with_key(m_database, bytePointer(data),
                                                    static_cast<size_t>(data.size()),
                                                    m_answered.request.get(), &opened);
        else if (status == SV_OK)
            status = sv_database_open_like(m_database, bytePointer(data),
                                           static_cast<size_t>(data.size()), &opened);
    } else {
        QByteArray keyFile;
        status = readAndOpen(m_path, m_keyFilePath, m_password, &opened, m_answered, keyFile);
        secureWipe(keyFile);
    }
    CoreDatabase database(opened);
    secureWipe(m_password);
    // The vault waits for this result before it locks, so delivery cannot
    // fail; a database that is no longer wanted is freed by the slot.
    if (QMetaObject::invokeMethod(m_vault, "onMergeOpened", Qt::QueuedConnection,
                                  Q_ARG(int, m_attempt), Q_ARG(int, status),
                                  Q_ARG(qulonglong, reinterpret_cast<qulonglong>(database.get())),
                                  Q_ARG(qulonglong,
                                        reinterpret_cast<qulonglong>(m_answered.request.get())))) {
        database.release();
        m_answered.request.release();
    }
}

AddTask::AddTask(Vault *vault, std::shared_ptr<std::atomic_bool> cancelled, int attempt,
                 const QString &databasePath, const QString &keyFilePath, const QString &name,
                 QByteArray password, uint32_t kdfLevel, int keySlot, AnsweredFile answered)
    : m_vault(vault)
    , m_cancelled(std::move(cancelled))
    , m_attempt(attempt)
    , m_databasePath(databasePath)
    , m_keyFilePath(keyFilePath)
    , m_name(name)
    , m_password(std::move(password))
    , m_kdfLevel(kdfLevel)
    , m_keySlot(keySlot)
    , m_answered(std::move(answered))
{
}

AddTask::~AddTask()
{
    secureWipe(m_password);
}

void AddTask::run()
{
    SvDatabase *opened = nullptr;
    QByteArray keyFile;
    int status = readAndOpen(m_databasePath, m_keyFilePath, m_password, &opened, m_answered,
                             keyFile);
    CoreDatabase database(opened);
    secureWipe(m_password);
    bool fromKdbx3 = false;
    if (status == SV_OK)
        status = sv_database_from_kdbx3(database.get(), &fromKdbx3);
    if (status == SV_OK && fromKdbx3)
        status = sv_database_set_kdf_level(database.get(), m_kdfLevel);
    // A PIN set elsewhere, maybe by someone else, does not count here.
    bool hadPin = false;
    if (status == SV_OK)
        status = sv_database_disable_quick_unlock(database.get(), &hadPin);
    const bool rewritten = fromKdbx3 || hadPin;
    // Nobody can tell whether the hardware key answered rightly for the file
    // written here, but the original did open.
    const bool unproven = rewritten && m_answered.request;
    CoreBytes saved;
    if (status == SV_OK && rewritten)
        status = saveWith(database.get(), m_answered.request.get(), saved.out());
    m_answered.request.reset();
    const QByteArray file = rewritten ? saved.view() : m_answered.data;
    // Only a database the credentials open is stored, together with the key
    // file that opened it. The key file goes first: a database without it
    // could not be opened, a leftover key file is removed by the next claim.
    if (status == SV_OK)
        status = Databases::claim(m_name);
    const bool claimed = status == SV_OK;
    if (status == SV_OK && !keyFile.isEmpty())
        status = createNewFile(Databases::keyFilePath(m_name), keyFile);
    secureWipe(keyFile);
    if (status == SV_OK && !Databases::setHardwareKeySlot(m_name, m_keySlot))
        status = StatusFileUnwritable;
    const QString path = Databases::databasePath(m_name);
    if (status == SV_OK && unproven
        && !keepOpenedVersion(path, m_answered.data, Databases::backupDirectory()))
        status = StatusFileUnwritable;
    if (status == SV_OK)
        status = createNewFile(path, file);
    // Claiming the name again removes what was stored for it.
    if (claimed && status != SV_OK)
        Databases::claim(m_name);
    deliver(m_vault, *m_cancelled, m_attempt, status, std::move(database), fileDigest(file),
            !rewritten);
}

CreateTask::CreateTask(Vault *vault, std::shared_ptr<std::atomic_bool> cancelled, int attempt,
                       const QString &name, QByteArray password, uint32_t kdfLevel)
    : m_vault(vault)
    , m_cancelled(std::move(cancelled))
    , m_attempt(attempt)
    , m_name(name)
    , m_password(std::move(password))
    , m_kdfLevel(kdfLevel)
{
}

CreateTask::~CreateTask()
{
    secureWipe(m_password);
}

void CreateTask::run()
{
    SvDatabase *created = nullptr;
    CoreBytes file;
    const QByteArray name = m_name.toUtf8();
    int status = sv_database_create(bytePointer(m_password), static_cast<size_t>(m_password.size()),
                                    bytePointer(name), static_cast<size_t>(name.size()),
                                    m_kdfLevel, unixSeconds(), &created, file.out());
    CoreDatabase database(created);
    secureWipe(m_password);
    if (status == SV_OK)
        status = Databases::claim(m_name);
    if (status == SV_OK)
        status = createNewFile(Databases::databasePath(m_name), file.view());
    deliver(m_vault, *m_cancelled, m_attempt, status, std::move(database),
            fileDigest(file.view()), false);
}
