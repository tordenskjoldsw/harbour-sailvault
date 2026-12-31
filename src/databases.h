#ifndef DATABASES_H
#define DATABASES_H

#include <QObject>
#include <QString>
#include <QStringList>

// The databases in the app's private data directory, which Sailjail keeps
// from other sandboxed apps. A database is known by its name: its file is
// databases/<name>.kdbx, its key file, if it has one, keyfiles/<name>.key.
class Databases : public QObject
{
    Q_OBJECT

public:
    // Where saveCopy writes.
    enum Location {
        Documents,
        Downloads
    };
    Q_ENUM(Location)

    // Results of saveCopy.
    enum CopyResult {
        CopySaved,
        CopyExists,
        CopyFailed
    };
    Q_ENUM(CopyResult)

    explicit Databases(QObject *parent = nullptr);

    // Empty when the name is not valid.
    static QString databasePath(const QString &name);
    static QString keyFilePath(const QString &name);
    static QString backupDirectory();
    static QString settingsPath();
    // The random secret that ties the PIN of a quick unlock to this phone.
    static QString deviceSecretPath();
    // The settings group with the state of the last sync of name.
    static QString syncSettingsGroup(const QString &name);
    // Drops that state; false when it could not be written.
    static bool forgetSync(const QString &name);
    // Drops only what the last sync left the server and this phone with, so
    // the next one downloads and merges first; the server stays confirmed.
    static bool forgetSyncedVersion(const QString &name);
    // Remembers which slot of a hardware key opens the database, 0 for none.
    // False when it could not be written.
    static bool setHardwareKeySlot(const QString &name, int slot);
    // Remembers that changes of the user are not in the file, so that the next
    // start can say so if they get lost. False when it could not be written.
    static bool setUnsavedChanges(const QString &name, bool unsaved);
    static bool hasUnsavedChanges(const QString &name);
    // Prepares storing a new database under name: creates the directories
    // and removes what an earlier database of that name left behind, a key
    // file, the state of its last sync, the slot of its hardware key, a note
    // about unsaved changes or its kept versions.
    // Returns StatusFileExists when the name is taken.
    static int claim(const QString &name);

    // Names that are not empty, have no surrounding spaces, do not start
    // with a dot, contain no slash and have at most 100 characters.
    Q_INVOKABLE static bool isValidName(const QString &name);
    Q_INVOKABLE static bool exists(const QString &name);
    Q_INVOKABLE static bool hasKeyFile(const QString &name);
    // The slot of the hardware key that opens the database, 1 or 2, or 0 when
    // it needs none.
    Q_INVOKABLE static int hardwareKeySlot(const QString &name);
    // Whether Vault::restoreOpenedVersion has something to bring back.
    Q_INVOKABLE static bool hasOpenedVersion(const QString &name);
    // The same for Vault::restoreReplacedVersion.
    Q_INVOKABLE static bool hasReplacedVersion(const QString &name);
    // Sorted ignoring case.
    Q_INVOKABLE static QStringList names();

    // The path of a copy named fileName.kdbx in location, or empty when
    // fileName is not a valid name. Its key file goes next to it as
    // fileName.key.
    Q_INVOKABLE static QString copyPath(int location, const QString &fileName);
    Q_INVOKABLE static bool copyExists(int location, const QString &fileName, bool withKeyFile);
    // Copies the stored database, and its key file when withKeyFile is set,
    // to location; existing files are never replaced.
    Q_INVOKABLE static CopyResult saveCopy(const QString &name, int location,
                                           const QString &fileName, bool withKeyFile);
};

#endif // DATABASES_H
