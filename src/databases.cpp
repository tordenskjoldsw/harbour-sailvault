#include "databases.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSettings>
#include <QStandardPaths>

#include "corebridge.h"
#include "databasefile.h"
#include "sailvault_core.h"

namespace {

const QString DatabaseSuffix = QStringLiteral(".kdbx");
const QString KeyFileSuffix = QStringLiteral(".key");

QString dataDirectory(const QString &name)
{
    return QStandardPaths::writableLocation(QStandardPaths::AppDataLocation) + QLatin1Char('/')
        + name;
}

QString databaseDirectory()
{
    return dataDirectory(QStringLiteral("databases"));
}

QString keyFileDirectory()
{
    return dataDirectory(QStringLiteral("keyfiles"));
}

QString hardwareKeySetting(const QString &name)
{
    return QStringLiteral("hardware-key/") + name;
}

QString unsavedChangesSetting(const QString &name)
{
    return QStringLiteral("unsaved-changes/") + name;
}

QString copyKeyFilePath(const QString &copyPath)
{
    return copyPath.left(copyPath.size() - DatabaseSuffix.size()) + KeyFileSuffix;
}

int copyFile(const QString &from, const QString &to, qint64 maxBytes)
{
    QByteArray data;
    int status = readBoundedFile(from, maxBytes, data);
    if (status == SV_OK)
        status = createNewFile(to, data);
    secureWipe(data);
    return status;
}

bool makePrivateDirectory(const QString &path)
{
    return QDir().mkpath(path)
        && QFile::setPermissions(path, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
}

} // namespace

Databases::Databases(QObject *parent)
    : QObject(parent)
{
}

QString Databases::databasePath(const QString &name)
{
    return isValidName(name) ? databaseDirectory() + QLatin1Char('/') + name + DatabaseSuffix
                             : QString();
}

QString Databases::keyFilePath(const QString &name)
{
    return isValidName(name) ? keyFileDirectory() + QLatin1Char('/') + name + KeyFileSuffix
                             : QString();
}

QString Databases::backupDirectory()
{
    return dataDirectory(QStringLiteral("backups"));
}

QString Databases::settingsPath()
{
    return QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation)
        + QStringLiteral("/settings.ini");
}

QString Databases::deviceSecretPath()
{
    return dataDirectory(QStringLiteral("device-secret"));
}

QString Databases::syncSettingsGroup(const QString &name)
{
    return QStringLiteral("sync-") + name;
}

bool Databases::forgetSync(const QString &name)
{
    QSettings settings(settingsPath(), QSettings::IniFormat);
    const QString group = syncSettingsGroup(name);
    if (!settings.childGroups().contains(group))
        return true;
    settings.remove(group);
    settings.sync();
    return settings.status() == QSettings::NoError;
}

bool Databases::forgetSyncedVersion(const QString &name)
{
    QSettings settings(settingsPath(), QSettings::IniFormat);
    settings.beginGroup(syncSettingsGroup(name));
    settings.remove(QStringLiteral("etag"));
    settings.remove(QStringLiteral("digest"));
    settings.sync();
    return settings.status() == QSettings::NoError;
}

bool Databases::setHardwareKeySlot(const QString &name, int slot)
{
    if (hardwareKeySlot(name) == slot)
        return true;
    QSettings settings(settingsPath(), QSettings::IniFormat);
    if (slot == 0)
        settings.remove(hardwareKeySetting(name));
    else
        settings.setValue(hardwareKeySetting(name), slot);
    settings.sync();
    return settings.status() == QSettings::NoError;
}

int Databases::hardwareKeySlot(const QString &name)
{
    const QSettings settings(settingsPath(), QSettings::IniFormat);
    const int slot = settings.value(hardwareKeySetting(name)).toInt();
    return slot == 1 || slot == 2 ? slot : 0;
}

bool Databases::setUnsavedChanges(const QString &name, bool unsaved)
{
    if (hasUnsavedChanges(name) == unsaved)
        return true;
    QSettings settings(settingsPath(), QSettings::IniFormat);
    if (unsaved)
        settings.setValue(unsavedChangesSetting(name), true);
    else
        settings.remove(unsavedChangesSetting(name));
    settings.sync();
    return settings.status() == QSettings::NoError;
}

bool Databases::hasUnsavedChanges(const QString &name)
{
    const QSettings settings(settingsPath(), QSettings::IniFormat);
    return !name.isEmpty() && settings.value(unsavedChangesSetting(name)).toBool();
}

int Databases::claim(const QString &name)
{
    if (!isValidName(name))
        return StatusFileUnwritable;
    if (!makePrivateDirectory(databaseDirectory()) || !makePrivateDirectory(keyFileDirectory()))
        return StatusFileUnwritable;
    if (exists(name))
        return StatusFileExists;
    const QString keyFile = keyFilePath(name);
    if (QFileInfo::exists(keyFile) && !QFile::remove(keyFile))
        return StatusFileUnwritable;
    // With the ETag of the earlier database, the sync would take an older
    // copy for the newer one and overwrite the server without merging.
    if (!forgetSync(name) || !setHardwareKeySlot(name, 0)
        || !setUnsavedChanges(name, false)
        || !removeKeptVersions(databasePath(name), backupDirectory()))
        return StatusFileUnwritable;
    return SV_OK;
}

bool Databases::isValidName(const QString &name)
{
    return !name.isEmpty() && name.size() <= 100 && name == name.trimmed()
        && !name.startsWith(QLatin1Char('.')) && !name.contains(QLatin1Char('/'))
        && !name.contains(QChar::Null);
}

bool Databases::exists(const QString &name)
{
    return isValidName(name) && QFileInfo::exists(databasePath(name));
}

bool Databases::hasKeyFile(const QString &name)
{
    return isValidName(name) && QFileInfo::exists(keyFilePath(name));
}

bool Databases::hasOpenedVersion(const QString &name)
{
    return exists(name)
        && differsFromKept(databasePath(name), backupDirectory(), KeptVersion::Opened);
}

bool Databases::hasReplacedVersion(const QString &name)
{
    return exists(name)
        && differsFromKept(databasePath(name), backupDirectory(), KeptVersion::Replaced);
}

QStringList Databases::names()
{
    QStringList result;
    const QStringList files = QDir(databaseDirectory())
                                  .entryList(QStringList(QLatin1Char('*') + DatabaseSuffix),
                                             QDir::Files, QDir::Name | QDir::IgnoreCase);
    for (const QString &file : files) {
        const QString name = file.left(file.size() - DatabaseSuffix.size());
        if (isValidName(name))
            result.append(name);
    }
    return result;
}

QString Databases::copyPath(int location, const QString &fileName)
{
    if (!isValidName(fileName))
        return QString();
    const QString folder = QStandardPaths::writableLocation(
        location == Downloads ? QStandardPaths::DownloadLocation
                              : QStandardPaths::DocumentsLocation);
    return folder + QLatin1Char('/') + fileName + DatabaseSuffix;
}

bool Databases::copyExists(int location, const QString &fileName, bool withKeyFile)
{
    const QString path = copyPath(location, fileName);
    return !path.isEmpty()
        && (QFileInfo::exists(path) || (withKeyFile && QFileInfo::exists(copyKeyFilePath(path))));
}

Databases::CopyResult Databases::saveCopy(const QString &name, int location,
                                          const QString &fileName, bool withKeyFile)
{
    const QString path = copyPath(location, fileName);
    if (!exists(name) || path.isEmpty() || (withKeyFile && !hasKeyFile(name)))
        return CopyFailed;
    if (copyExists(location, fileName, withKeyFile))
        return CopyExists;
    int status = copyFile(databasePath(name), path, MaxDatabaseBytes);
    // Half a copy is no use: a database without the key file it was saved
    // with cannot be opened.
    if (status == SV_OK && withKeyFile) {
        status = copyFile(keyFilePath(name), copyKeyFilePath(path), MaxKeyFileBytes);
        if (status != SV_OK)
            QFile::remove(path);
    }
    switch (status) {
    case SV_OK:
        return CopySaved;
    case StatusFileExists:
        return CopyExists;
    default:
        return CopyFailed;
    }
}
