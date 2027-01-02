#ifndef DATABASEFILE_H
#define DATABASEFILE_H

#include <QByteArray>
#include <QString>

// File I/O for databases, key files and exports, mostly on pool threads.
// Negative statuses complement the core's SV_* codes.
enum DatabaseFileStatus {
    StatusFileUnreadable = -1,
    StatusTooLarge = -2,
    StatusFileUnwritable = -3,
    StatusFileExists = -4,
    StatusFileChanged = -5,
    // A KDBX 3 file, for which hardware keys are not supported.
    StatusKdbx3HardwareKey = -6,
    StatusKeyFileTooLarge = -7
};

const qint64 MaxDatabaseBytes = 256 * 1024 * 1024;
// Any file can be a key file in KeePassXC, also a photo. The whole file is in
// memory while it is hashed.
const qint64 MaxKeyFileBytes = 32 * 1024 * 1024;

// Reads a regular file of at most maxBytes into one exact allocation of the
// size seen at open time, so a file swapped while reading cannot grow the
// buffer and no partial copies are left behind by reallocation.
int readBoundedFile(const QString &path, qint64 maxBytes, QByteArray &out);
// Reads at most the first length bytes of a regular file.
int readFileStart(const QString &path, int length, QByteArray &out);

QByteArray fileDigest(const QByteArray &data);

// Versions of a database kept outside the rotation of backups, one of each.
enum class KeptVersion {
    // The version last unlocked before a save. A save can only be verified
    // with the answer of the hardware key it was made with, so a wrong answer
    // gives a file that does not open, and a few of those would push every
    // good backup out of the rotation.
    Opened,
    // The file that bringBack replaced last.
    Replaced
};

// Replaces the database file without a window in which it is incomplete:
// copies the current file into backupDir (keeping the newest three), writes
// data to a temporary file next to the database, syncs and re-reads it, then
// renames it over the original. A file that no longer matches expectedDigest
// was changed by another program; it is replaced too, its backup is kept
// outside the rotation, and replacedChangedFile reports it. A file that
// matches openedDigest also becomes the kept version Opened.
int writeDatabaseFile(const QString &path, const QByteArray &data, const QString &backupDir,
                      const QByteArray &expectedDigest, const QByteArray &openedDigest,
                      bool &replacedChangedFile);

// Keeps data as the version Opened of a database that is not stored yet.
bool keepOpenedVersion(const QString &path, const QByteArray &data, const QString &backupDir);
// Whether there is such a version and the database file is another one. Only
// compares size and modification time, which the copies share with the file
// they were made from.
bool differsFromKept(const QString &path, const QString &backupDir, KeptVersion kept);
// Makes the kept version the database file, and the file it replaces the
// version Replaced. If the app is killed meanwhile, the next call that looks
// at the kept versions or writes the database finishes the job.
int bringBack(const QString &path, const QString &backupDir, KeptVersion kept);
bool removeKeptVersions(const QString &path, const QString &backupDir);

// Writes a new file, readable by the owner only, that must not exist yet:
// the data goes to a temporary file, is synced and read back, then is
// linked to path, which fails instead of replacing a file that appeared
// meanwhile.
int createNewFile(const QString &path, const QByteArray &data);

// Removes every backup of the database at path, also the kept versions.
bool removeBackups(const QString &databasePath, const QString &backupDir);

#endif // DATABASEFILE_H
