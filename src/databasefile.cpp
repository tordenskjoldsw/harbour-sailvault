#include "databasefile.h"

#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QStringList>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "sailvault_core.h"
#include "corebridge.h"

namespace {

const int BackupsToKeep = 3;

// Makes a rename or a new file durable: the directory entry is synced too.
bool syncDirectory(const QString &path)
{
    const int fd = ::open(QFile::encodeName(path).constData(), O_RDONLY | O_DIRECTORY);
    if (fd < 0)
        return false;
    const bool synced = ::fsync(fd) == 0;
    ::close(fd);
    return synced;
}

bool writeAll(int fd, const QByteArray &data)
{
    qint64 done = 0;
    while (done < data.size()) {
        const ssize_t length = ::write(fd, data.constData() + done,
                                       static_cast<size_t>(data.size() - done));
        if (length < 0 && errno == EINTR)
            continue;
        if (length <= 0)
            return false;
        done += length;
    }
    return true;
}

// Reads the file back from the start and compares it with data; one byte more
// is requested to notice a longer file. The copy may hold a key file and is
// wiped.
bool readsBackAs(int fd, const QByteArray &data)
{
    QByteArray readBack(data.size() + 1, Qt::Uninitialized);
    qint64 done = 0;
    while (done < readBack.size()) {
        const ssize_t length = ::pread(fd, readBack.data() + done,
                                       static_cast<size_t>(readBack.size() - done), done);
        if (length < 0 && errno == EINTR)
            continue;
        if (length <= 0)
            break;
        done += length;
    }
    const bool same = done == data.size() && ::memcmp(readBack.constData(), data.constData(),
                                                      static_cast<size_t>(data.size())) == 0;
    secureWipe(readBack);
    return same;
}

// Writes data to a new temporary file and reads it back through the same
// descriptor. POSIX calls keep QFile's buffers from holding unwiped copies.
// A leftover file or a symlink another app planted at tempPath is removed
// first, and O_EXCL | O_NOFOLLOW refuses anything that appears there in
// between, so the write never follows a link. A copy gets the modification
// time of the file it was made from.
bool writeTemporary(const QString &tempPath, mode_t mode, const QByteArray &data,
                    const timespec *modified = nullptr)
{
    const QByteArray name = QFile::encodeName(tempPath);
    if (::unlink(name.constData()) != 0 && errno != ENOENT)
        return false;
    const int fd = ::open(name.constData(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                          mode);
    if (fd < 0)
        return false;
    const timespec times[2] = {{0, UTIME_OMIT}, modified ? *modified : timespec{0, UTIME_OMIT}};
    const bool written = ::fchmod(fd, mode) == 0 && writeAll(fd, data)
        && ::futimens(fd, times) == 0 && ::fsync(fd) == 0 && readsBackAs(fd, data);
    return ::close(fd) == 0 && written;
}

// Exactly this database's backups: a wildcard would also match those of
// "Work-old" for "Work".
QRegularExpression backupPattern(const QString &databasePath, bool withChangedElsewhere)
{
    const QString base = QFileInfo(databasePath).completeBaseName();
    return QRegularExpression(QStringLiteral("^%1-\\d{8}-\\d{6}-\\d{3}%2\\.kdbx$")
                                  .arg(QRegularExpression::escape(base),
                                       withChangedElsewhere ? QStringLiteral("(-changed-elsewhere)?")
                                                            : QString()));
}

// One name for each database, so the next backup replaces what a crash left.
QString temporaryBackupPath(const QString &databasePath, const QDir &backupDir)
{
    return backupDir.filePath(QFileInfo(databasePath).completeBaseName()
                              + QStringLiteral(".sailvault-tmp"));
}

// Cannot be the name of another database's kept version or backup: those end
// in the same suffix once more, or in a timestamp.
QString keptPath(const QString &databasePath, const QString &backupDir, KeptVersion kept)
{
    return QDir(backupDir).filePath(QFileInfo(databasePath).completeBaseName()
                                    + (kept == KeptVersion::Opened
                                           ? QStringLiteral("-opened.kdbx")
                                           : QStringLiteral("-replaced.kdbx")));
}

// Holds the file that bringBack replaces until it is the version Replaced.
QString replacingPath(const QString &databasePath, const QString &backupDir)
{
    return QDir(backupDir).filePath(QFileInfo(databasePath).completeBaseName()
                                    + QStringLiteral(".sailvault-replacing"));
}

bool removeIfPresent(const QByteArray &name)
{
    return ::unlink(name.constData()) == 0 || errno == ENOENT;
}

// Finishes what bringBack was cut off from. As long as the name still links
// to the database file, nothing was replaced. A save and the database list
// may both get here: what the other one finished is no failure.
bool settleReplaced(const QString &databasePath, const QString &backupDir)
{
    const QByteArray replacing = QFile::encodeName(replacingPath(databasePath, backupDir));
    struct stat replaced;
    if (::stat(replacing.constData(), &replaced) != 0)
        return errno == ENOENT;
    struct stat current;
    if (::stat(QFile::encodeName(databasePath).constData(), &current) == 0
        && current.st_dev == replaced.st_dev && current.st_ino == replaced.st_ino)
        return removeIfPresent(replacing);
    const QString replacedPath = keptPath(databasePath, backupDir, KeptVersion::Replaced);
    if (::rename(replacing.constData(), QFile::encodeName(replacedPath).constData()) != 0
        && errno != ENOENT)
        return false;
    // A rename between two links to the same file leaves both.
    return removeIfPresent(replacing) && syncDirectory(backupDir);
}

// A backup gets its name once it is complete: a partial one would take the
// place of a good one.
bool writeBackup(const QString &databasePath, const QByteArray &data, const QString &backupDir,
                 const QString &backupPath, const timespec *modified = nullptr)
{
    const QDir dir(backupDir);
    if (!dir.mkpath(QStringLiteral(".")))
        return false;
    const QString tempPath = temporaryBackupPath(databasePath, dir);
    if (!writeTemporary(tempPath, S_IRUSR | S_IWUSR, data, modified)
        || ::rename(QFile::encodeName(tempPath).constData(),
                    QFile::encodeName(backupPath).constData()) != 0) {
        QFile::remove(tempPath);
        return false;
    }
    return true;
}

// Backups are named after the database with a UTC timestamp, so sorting by
// name sorts by age. A version another program wrote is replaced without a
// merge, so its backup is marked and stays out of the rotation.
bool backUp(const QString &databasePath, const QByteArray &current, const QString &backupDir,
            bool changedElsewhere)
{
    QDir dir(backupDir);
    QStringList backups = dir.entryList(QDir::Files, QDir::Name)
                              .filter(backupPattern(databasePath, false));
    // Tries that fail after the backup do not fill the rotation with copies.
    QByteArray newest;
    if (!changedElsewhere && !backups.isEmpty()
        && readBoundedFile(dir.filePath(backups.last()), MaxDatabaseBytes, newest) == SV_OK
        && newest == current)
        return syncDirectory(backupDir);
    const QString base = QFileInfo(databasePath).completeBaseName();
    const QString stamp = QDateTime::currentDateTimeUtc().toString(QStringLiteral("yyyyMMdd-HHmmss-zzz"));
    const QString suffix = changedElsewhere ? QStringLiteral("-changed-elsewhere.kdbx")
                                            : QStringLiteral(".kdbx");
    const QString backupPath = dir.filePath(base + QLatin1Char('-') + stamp + suffix);
    if (!writeBackup(databasePath, current, backupDir, backupPath))
        return false;

    backups = dir.entryList(QDir::Files, QDir::Name).filter(backupPattern(databasePath, false));
    while (backups.size() > BackupsToKeep)
        dir.remove(backups.takeFirst());
    return syncDirectory(backupDir);
}

bool keep(const QString &databasePath, const QByteArray &data, const QString &backupDir,
          KeptVersion kept, const timespec *modified)
{
    return writeBackup(databasePath, data, backupDir, keptPath(databasePath, backupDir, kept),
                       modified)
        && syncDirectory(backupDir);
}

// The new content keeps the database file's permissions.
int replaceFile(const QString &path, const QByteArray &data, const timespec *modified = nullptr)
{
    struct stat info;
    if (::stat(QFile::encodeName(path).constData(), &info) != 0)
        return StatusFileUnwritable;
    const QString tempPath = path + QStringLiteral(".sailvault-tmp");
    if (!writeTemporary(tempPath, info.st_mode & 0777, data, modified)
        || ::rename(QFile::encodeName(tempPath).constData(),
                    QFile::encodeName(path).constData()) != 0) {
        QFile::remove(tempPath);
        return StatusFileUnwritable;
    }
    // The file holds the new content once renamed. A failed directory sync
    // only leaves the rename less durable; reporting a failure would keep
    // the old digest and flag the next save as a change by another program.
    syncDirectory(QFileInfo(path).absolutePath());
    return SV_OK;
}

// Only regular files are read: a FIFO planted under a picked name would
// block, and O_NONBLOCK keeps the open itself from blocking on one.
int openRegularFile(const QString &path, struct stat &info)
{
    const int fd = ::open(QFile::encodeName(path).constData(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0 && (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode))) {
        ::close(fd);
        return -1;
    }
    return fd;
}

bool readFully(int fd, char *data, qint64 length)
{
    qint64 done = 0;
    while (done < length) {
        const ssize_t read = ::read(fd, data + done, static_cast<size_t>(length - done));
        if (read < 0 && errno == EINTR)
            continue;
        if (read <= 0)
            return false;
        done += read;
    }
    return true;
}

} // namespace

// POSIX calls instead of QFile, whose read buffer keeps an unwiped copy of
// small files such as key files.
int readBoundedFile(const QString &path, qint64 maxBytes, QByteArray &out)
{
    struct stat info;
    const int fd = openRegularFile(path, info);
    if (fd < 0)
        return StatusFileUnreadable;
    int status = SV_OK;
    if (info.st_size > maxBytes) {
        status = StatusTooLarge;
    } else {
        out = QByteArray(static_cast<int>(info.st_size), Qt::Uninitialized);
        if (!readFully(fd, out.data(), info.st_size)) {
            secureWipe(out);
            status = StatusFileUnreadable;
        }
    }
    ::close(fd);
    return status;
}

int readFileStart(const QString &path, int length, QByteArray &out)
{
    struct stat info;
    const int fd = openRegularFile(path, info);
    if (fd < 0)
        return StatusFileUnreadable;
    out = QByteArray(static_cast<int>(qMin<qint64>(length, info.st_size)), Qt::Uninitialized);
    const bool read = readFully(fd, out.data(), out.size());
    ::close(fd);
    if (!read) {
        out.clear();
        return StatusFileUnreadable;
    }
    return SV_OK;
}

QByteArray fileDigest(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Sha256);
}

int writeDatabaseFile(const QString &path, const QByteArray &data, const QString &backupDir,
                      const QByteArray &expectedDigest, const QByteArray &openedDigest,
                      bool &replacedChangedFile)
{
    // Read before the content: a change in between makes the copies look
    // different from the file, never the same.
    struct stat info;
    if (::stat(QFile::encodeName(path).constData(), &info) != 0)
        return StatusFileUnreadable;
    QByteArray current;
    const int status = readBoundedFile(path, MaxDatabaseBytes, current);
    if (status != SV_OK)
        return status;
    const QByteArray digest = fileDigest(current);
    replacedChangedFile = digest != expectedDigest;
    // The rotation comes last: tries that fail before it do not fill it.
    if (!settleReplaced(path, backupDir)
        || (digest == openedDigest
         && !keep(path, current, backupDir, KeptVersion::Opened, &info.st_mtim))
        || !backUp(path, current, backupDir, replacedChangedFile))
        return StatusFileUnwritable;
    return replaceFile(path, data);
}

bool keepOpenedVersion(const QString &path, const QByteArray &data, const QString &backupDir)
{
    return keep(path, data, backupDir, KeptVersion::Opened, nullptr);
}

bool differsFromKept(const QString &path, const QString &backupDir, KeptVersion kept)
{
    settleReplaced(path, backupDir);
    struct stat version;
    struct stat current;
    return ::stat(QFile::encodeName(keptPath(path, backupDir, kept)).constData(), &version) == 0
        && ::stat(QFile::encodeName(path).constData(), &current) == 0
        && (version.st_size != current.st_size
            || version.st_mtim.tv_sec != current.st_mtim.tv_sec
            || version.st_mtim.tv_nsec != current.st_mtim.tv_nsec);
}

int bringBack(const QString &path, const QString &backupDir, KeptVersion kept)
{
    if (!settleReplaced(path, backupDir))
        return StatusFileUnwritable;
    const QString versionPath = keptPath(path, backupDir, kept);
    struct stat info;
    if (::stat(QFile::encodeName(versionPath).constData(), &info) != 0)
        return StatusFileUnreadable;
    QByteArray version;
    int status = readBoundedFile(versionPath, MaxDatabaseBytes, version);
    if (status != SV_OK)
        return status;

    // A second name keeps the present file through the replacement, and
    // settleReplaced finds it when the app is killed in between.
    const QByteArray name = QFile::encodeName(path);
    const QByteArray replacing = QFile::encodeName(replacingPath(path, backupDir));
    if (::link(name.constData(), replacing.constData()) != 0)
        return StatusFileUnwritable;
    status = syncDirectory(backupDir) ? replaceFile(path, version, &info.st_mtim)
                                      : int(StatusFileUnwritable);
    if (status != SV_OK) {
        ::unlink(replacing.constData());
        return status;
    }
    if (settleReplaced(path, backupDir))
        return SV_OK;
    // Without its name as a kept version the present file goes back.
    if (::rename(replacing.constData(), name.constData()) != 0)
        return SV_OK;
    syncDirectory(QFileInfo(path).absolutePath());
    return StatusFileUnwritable;
}

bool removeKeptVersions(const QString &path, const QString &backupDir)
{
    bool removed = true;
    for (const KeptVersion kept : {KeptVersion::Opened, KeptVersion::Replaced}) {
        const QString version = keptPath(path, backupDir, kept);
        removed = (!QFileInfo::exists(version) || QFile::remove(version)) && removed;
    }
    const QString replacing = replacingPath(path, backupDir);
    return (!QFileInfo::exists(replacing) || QFile::remove(replacing)) && removed;
}

int createNewFile(const QString &path, const QByteArray &data)
{
    const QByteArray name = QFile::encodeName(path);
    if (::access(name.constData(), F_OK) == 0)
        return StatusFileExists;
    const QString tempPath = path + QStringLiteral(".sailvault-tmp");
    const QByteArray tempName = QFile::encodeName(tempPath);
    if (!writeTemporary(tempPath, S_IRUSR | S_IWUSR, data)) {
        ::unlink(tempName.constData());
        return StatusFileUnwritable;
    }
    const int linked = ::link(tempName.constData(), name.constData());
    const int linkError = errno;
    ::unlink(tempName.constData());
    if (linked != 0)
        return linkError == EEXIST ? StatusFileExists : StatusFileUnwritable;
    // As after a rename: the file exists now, and a retry would only find it.
    syncDirectory(QFileInfo(path).absolutePath());
    return SV_OK;
}

bool removeBackups(const QString &databasePath, const QString &backupDir)
{
    QDir dir(backupDir);
    bool removed = true;
    const QStringList backups = dir.entryList(QDir::Files).filter(backupPattern(databasePath, true));
    for (const QString &backup : backups)
        removed = dir.remove(backup) && removed;
    const QString tempPath = temporaryBackupPath(databasePath, dir);
    return (!QFile::exists(tempPath) || QFile::remove(tempPath))
        && removeKeptVersions(databasePath, backupDir) && removed;
}
