#ifndef VAULTTASKS_H
#define VAULTTASKS_H

#include <QByteArray>
#include <QRunnable>
#include <QString>

#include <atomic>
#include <memory>

#include "corebridge.h"

class KeyContact;
class Vault;

// The vault's work on pool threads. Each task hands its result to a private
// slot of the vault through a queued call. A task whose result is no longer
// wanted frees it itself. The vault outlives every task: its destructor
// cancels and waits for the pool.

// Whether a file, or its first 12 bytes, are in the KDBX 3 format.
bool isKdbx3(const QByteArray &data);

// A file that was read before its hardware key was asked, with the answers.
// Without a request the task reads the file itself.
struct AnsweredFile
{
    CoreKeyRequest request;
    QByteArray data;
};

// Collects the challenges for one contact with the hardware key: for the
// file at path, or for data when path is empty, if there is any, and for the
// save that follows. Hands them to the contact's onRequestReady.
class KeyRequestTask : public QRunnable
{
public:
    KeyRequestTask(KeyContact *contact, int run, const QString &path, const QByteArray &data,
                   bool forSave);

    void run() override;

private:
    KeyContact *m_contact;
    int m_run;
    QString m_path;
    QByteArray m_data;
    bool m_forSave;
};

// Reads the database and key file and runs the KDF.
class UnlockTask : public QRunnable
{
public:
    UnlockTask(Vault *vault, std::shared_ptr<std::atomic_bool> cancelled, int attempt,
               const QString &databasePath, const QString &keyFilePath, QByteArray password,
               AnsweredFile answered = AnsweredFile());
    ~UnlockTask() override;

    void run() override;

private:
    Vault *m_vault;
    std::shared_ptr<std::atomic_bool> m_cancelled;
    int m_attempt;
    QString m_databasePath;
    QString m_keyFilePath;
    QByteArray m_password;
    AnsweredFile m_answered;
};

// Reads the database and opens it with the PIN; the ticket is used up.
class PinUnlockTask : public QRunnable
{
public:
    PinUnlockTask(Vault *vault, std::shared_ptr<std::atomic_bool> cancelled, int attempt,
                  const QString &databasePath, CoreTicket ticket, QByteArray pin,
                  AnsweredFile answered = AnsweredFile());
    ~PinUnlockTask() override;

    void run() override;

private:
    Vault *m_vault;
    std::shared_ptr<std::atomic_bool> m_cancelled;
    int m_attempt;
    QString m_databasePath;
    CoreTicket m_ticket;
    QByteArray m_pin;
    AnsweredFile m_answered;
};

// Opens the stored quick unlock settings, which runs the KDF, while the
// database is already in use.
class QuickUnlockTask : public QRunnable
{
public:
    QuickUnlockTask(Vault *vault, int attempt, CoreStoredQuickUnlock stored);

    void run() override;

private:
    Vault *m_vault;
    int m_attempt;
    CoreStoredQuickUnlock m_stored;
};

// Derives a new PIN, which runs the KDF. The vault keeps the handle alive
// and read-only until the result arrives.
class PinTask : public QRunnable
{
public:
    PinTask(Vault *vault, int attempt, const SvDatabase *database, QByteArray pin, uint32_t hours);
    ~PinTask() override;

    void run() override;

private:
    Vault *m_vault;
    int m_attempt;
    const SvDatabase *m_database;
    QByteArray m_pin;
    uint32_t m_hours;
};

// Serializes the database, which runs the KDF, and replaces the file. The
// vault keeps the handle alive and read-only until the result arrives.
// openedDigest is of the version this session unlocked. A database with a
// hardware key needs the answered request.
class SaveTask : public QRunnable
{
public:
    SaveTask(Vault *vault, int attempt, const SvDatabase *database, const QString &databasePath,
             const QByteArray &expectedDigest, const QByteArray &openedDigest,
             CoreKeyRequest request);

    void run() override;

private:
    Vault *m_vault;
    int m_attempt;
    const SvDatabase *m_database;
    QString m_databasePath;
    QByteArray m_expectedDigest;
    QByteArray m_openedDigest;
    CoreKeyRequest m_request;
};

// Rates the passwords of all entries for the password report. The core
// lends each password to the estimator; the whole walk runs on a stack of
// its own that is overwritten afterwards, so neither leaves a trace of a
// password. The vault keeps the handle alive and read-only until the result
// arrives; cancelled stops the walk before the next estimate.
class ReportTask : public QRunnable
{
public:
    ReportTask(Vault *vault, int attempt, const SvDatabase *database,
               std::shared_ptr<std::atomic_bool> cancelled);

    void run() override;

private:
    Vault *m_vault;
    int m_attempt;
    const SvDatabase *m_database;
    std::shared_ptr<std::atomic_bool> m_cancelled;
};

// Opens another copy of the database for a merge: with the credentials
// the open database holds, which keeps its handle alive and read-only until
// the result arrives, or with the file's own password, key file and hardware
// key. Hands the request back for the save that follows.
class MergeTask : public QRunnable
{
public:
    MergeTask(Vault *vault, int attempt, const SvDatabase *database, const QString &path);
    // A copy already read, such as a download.
    MergeTask(Vault *vault, int attempt, const SvDatabase *database, AnsweredFile file);
    MergeTask(Vault *vault, int attempt, const QString &path, QByteArray password,
              const QString &keyFilePath, AnsweredFile answered = AnsweredFile());
    ~MergeTask() override;

    void run() override;

private:
    Vault *m_vault;
    int m_attempt;
    const SvDatabase *m_database;
    QString m_path;
    QByteArray m_password;
    QString m_keyFilePath;
    AnsweredFile m_answered;
};

// Reads a database file and its key file from outside the app, unlocks
// them and stores copies under name; a KDBX 3 file is stored as the KDBX 4
// file it becomes, with Argon2id at kdfLevel. The unlocked handle is handed
// over like an unlock does. keySlot is the slot of the hardware key that
// answered, 0 for none.
class AddTask : public QRunnable
{
public:
    AddTask(Vault *vault, std::shared_ptr<std::atomic_bool> cancelled, int attempt,
            const QString &databasePath, const QString &keyFilePath, const QString &name,
            QByteArray password, uint32_t kdfLevel, int keySlot = 0,
            AnsweredFile answered = AnsweredFile());
    ~AddTask() override;

    void run() override;

private:
    Vault *m_vault;
    std::shared_ptr<std::atomic_bool> m_cancelled;
    int m_attempt;
    QString m_databasePath;
    QString m_keyFilePath;
    QString m_name;
    QByteArray m_password;
    uint32_t m_kdfLevel;
    int m_keySlot;
    AnsweredFile m_answered;
};

// Creates the database and stores its file under name, then hands over the
// unlocked handle like an unlock does.
class CreateTask : public QRunnable
{
public:
    CreateTask(Vault *vault, std::shared_ptr<std::atomic_bool> cancelled, int attempt,
               const QString &name, QByteArray password, uint32_t kdfLevel);
    ~CreateTask() override;

    void run() override;

private:
    Vault *m_vault;
    std::shared_ptr<std::atomic_bool> m_cancelled;
    int m_attempt;
    QString m_name;
    QByteArray m_password;
    uint32_t m_kdfLevel;
};

#endif // VAULTTASKS_H
