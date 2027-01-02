// Reopening a locked database with a PIN through the real Vault and core:
// one attempt, a time limit from the master password on, which is needed to
// set a PIN, and nothing kept across a restart or for another database.
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QGuiApplication>
#include <QProcess>
#include <QScopedPointer>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QThreadPool>
#include <QtTest>

#include <csignal>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "databases.h"
#include "vault.h"

namespace {

const int TimeoutMs = 60000;
const QString Password = QStringLiteral("made-up master password");
const QString Pin = QStringLiteral("271828");
const QString NewPin = QStringLiteral("314159");
const QString Name = QStringLiteral("Test");
const int HourSeconds = 60 * 60;

int bootTimeOffsetSeconds = 0;

QVariantMap title(const QString &title)
{
    QVariantMap fields;
    fields.insert(QStringLiteral("Title"), title);
    return fields;
}

QByteArray readFile(const QString &path)
{
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
}

// Writes past this size fail, as on a full disk.
bool limitFileSize(rlim_t bytes)
{
    std::signal(SIGXFSZ, SIG_IGN);
    rlimit limit;
    if (::getrlimit(RLIMIT_FSIZE, &limit) != 0)
        return false;
    limit.rlim_cur = qMin(bytes, limit.rlim_max);
    return ::setrlimit(RLIMIT_FSIZE, &limit) == 0;
}

// What keepassxc-cli prints, with these lines as its input.
QByteArray keepassxc(const QStringList &arguments, const QStringList &input)
{
    QProcess process;
    process.start(QStringLiteral("keepassxc-cli"), arguments);
    process.write(input.join(QLatin1Char('\n')).toUtf8() + '\n');
    process.closeWriteChannel();
    return process.waitForFinished(TimeoutMs) && process.exitCode() == 0
        ? process.readAllStandardOutput() : QByteArray();
}

} // namespace

// Replaces the C library's function in this program, so a test can move the
// clock the deadlines are measured on.
extern "C" int clock_gettime(clockid_t clock, timespec *time) noexcept
{
    const long result = syscall(SYS_clock_gettime, clock, time);
    if (result == 0 && clock == CLOCK_BOOTTIME)
        time->tv_sec += bootTimeOffsetSeconds;
    return static_cast<int>(result);
}

class QuickUnlockTest : public QObject
{
    Q_OBJECT

private slots:
    void init();
    void cleanup();
    void isOffByDefault();
    void aPinReopensTheDatabase();
    void aWrongPinAsksForTheMasterPassword();
    void aWrongMasterPasswordEndsThePin();
    void thePinExpires();
    void aPinUnlockDoesNotExtendTheLimit();
    void aShorterLimitCountsFromTheMasterPassword();
    void aRestartAsksForTheMasterPassword();
    void anotherDatabaseEndsThePin();
    void turningItOffEndsThePin();
    void aSimplePinIsRefused();
    void settingAPinNeedsTheMasterPassword();
    void aLongerLimitNeedsTheMasterPassword();
    void anIncompletePinKeepsTheAttempt();
    void aSimplePatternIsAWrongPin();
    void aPinIsNotSetDuringASave();
    void aPinThatWasNotSavedOpensNothing();
    void aPhotoCanBeTheKeyFile();
    void aKeyFileThatIsTooLargeIsNamed();
    void anAddedDatabaseLosesItsPin();
    void worksWithAKeyFile();
    void aLockDuringAPinUnlockEndsThePin();
    void deletingTheDatabaseEndsThePin();
    void aLockWhileThePinIsChangedWaitsForIt();
    void closingWhileThePinIsChangedKeepsTheFile();
    void thePinExpiresDuringTheUnlock();
    void theDatabaseIsUsableWhileThePinIsLoaded();
    void aLockWhileThePinIsLoadedKeepsThePin();
    void anAddedDatabaseHasNoPinWhenTheAppClosesMeanwhile();
    void thePinCountsFromTheEntryOfTheMasterPassword();
    void thePinExpiresWhileItIsLoaded();
    void aMissingOrDamagedFileUsesUpTheAttempt();
    void aDoubleTapIsOneAttempt();
    void thePinIsAppliedOnlyWhenNoTaskReadsTheDatabase();
    void showsThatALockWaits();
    void settingsThatDoNotCountAreRemoved();
    void anOlderCopyDoesNotBringThePinBack();
    void aCopyWithoutThePhoneHasNoPin();
    void aDamagedDeviceSecretIsReplaced();
    void anUnreadableDeviceSecretKeepsTheSettings();
    void aDanglingDeviceSecretKeepsTheSettings();
    void failedSavesKeepTheBackups();

private:
    // A copy of the database that KeePassXC protected with this key file too.
    QString copyWithKeyFile(const QByteArray &keyFile);
    void waitFor(Vault::State state);
    void waitForSave();
    void enable(int hours);
    void unlock(const QString &password);
    void unlockWithPin(const QString &pin);

    QScopedPointer<QTemporaryDir> m_home;
    QScopedPointer<Vault> m_vault;
};

void QuickUnlockTest::init()
{
    bootTimeOffsetSeconds = 0;
    m_home.reset(new QTemporaryDir);
    QVERIFY(m_home->isValid());
    qputenv("XDG_DATA_HOME", m_home->path().toLocal8Bit() + "/data");
    qputenv("XDG_CONFIG_HOME", m_home->path().toLocal8Bit() + "/config");
    m_vault.reset(new Vault);
    m_vault->createDatabase(Name, Password, Vault::KdfStandard);
    waitFor(Vault::Unlocked);
}

void QuickUnlockTest::cleanup()
{
    m_vault.reset();
    m_home.reset();
}

void QuickUnlockTest::waitFor(Vault::State state)
{
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->state(), state, TimeoutMs);
}

void QuickUnlockTest::waitForSave()
{
    QTRY_VERIFY_WITH_TIMEOUT(!m_vault->saving(), TimeoutMs);
    QVERIFY(!m_vault->dirty());
}

void QuickUnlockTest::enable(int hours)
{
    QVERIFY(m_vault->setPin(Pin, hours, Password));
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->quickUnlockHours(), hours, TimeoutMs);
    waitForSave();
}

void QuickUnlockTest::unlock(const QString &password)
{
    m_vault->unlock(password);
    QTRY_VERIFY_WITH_TIMEOUT(m_vault->state() != Vault::Unlocking, TimeoutMs);
    QTRY_VERIFY_WITH_TIMEOUT(!m_vault->loadingQuickUnlock(), TimeoutMs);
}

void QuickUnlockTest::unlockWithPin(const QString &pin)
{
    m_vault->unlockWithPin(pin);
    QTRY_VERIFY_WITH_TIMEOUT(m_vault->state() != Vault::Unlocking, TimeoutMs);
    QTRY_VERIFY_WITH_TIMEOUT(!m_vault->loadingQuickUnlock(), TimeoutMs);
}

void QuickUnlockTest::isOffByDefault()
{
    QCOMPARE(m_vault->quickUnlockHours(), 0);
    m_vault->lock();
    QVERIFY(!m_vault->quickUnlockReady());
    unlockWithPin(Pin);
    QCOMPARE(m_vault->state(), Vault::Locked);
}

void QuickUnlockTest::aPinReopensTheDatabase()
{
    enable(6);
    QVERIFY(!m_vault->quickUnlockReady());
    m_vault->lock();
    QVERIFY(m_vault->quickUnlockReady());
    unlockWithPin(Pin);
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    QVERIFY(!m_vault->quickUnlockReady());

    // The reopened database saves, and the master password still opens it.
    QVariantMap fields;
    fields.insert(QStringLiteral("Title"), QStringLiteral("Added"));
    QVERIFY(m_vault->addEntry(QString(), fields));
    waitForSave();
    m_vault->lock();
    QVERIFY(m_vault->quickUnlockReady());
    unlock(Password);
    QCOMPARE(m_vault->state(), Vault::Unlocked);
}

void QuickUnlockTest::aWrongPinAsksForTheMasterPassword()
{
    enable(6);
    m_vault->lock();
    unlockWithPin(QStringLiteral("271829"));
    QCOMPARE(m_vault->state(), Vault::Locked);
    QCOMPARE(m_vault->error(), Vault::WrongPin);
    QVERIFY(!m_vault->quickUnlockReady());
    unlockWithPin(Pin);
    QCOMPARE(m_vault->state(), Vault::Locked);

    // The PIN itself stays: it works again after the master password.
    unlock(Password);
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    m_vault->lock();
    unlockWithPin(Pin);
    QCOMPARE(m_vault->state(), Vault::Unlocked);
}

void QuickUnlockTest::aWrongMasterPasswordEndsThePin()
{
    enable(6);
    m_vault->lock();
    unlock(QStringLiteral("wrong"));
    QCOMPARE(m_vault->error(), Vault::WrongCredentials);
    QVERIFY(!m_vault->quickUnlockReady());
}

void QuickUnlockTest::thePinExpires()
{
    enable(6);
    m_vault->lock();
    bootTimeOffsetSeconds = 6 * HourSeconds - 60;
    QVERIFY(m_vault->quickUnlockReady());
    bootTimeOffsetSeconds = 6 * HourSeconds;
    QVERIFY(!m_vault->quickUnlockReady());
    unlockWithPin(Pin);
    QCOMPARE(m_vault->state(), Vault::Locked);
}

void QuickUnlockTest::aPinUnlockDoesNotExtendTheLimit()
{
    enable(6);
    m_vault->lock();
    bootTimeOffsetSeconds = 5 * HourSeconds;
    unlockWithPin(Pin);
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    m_vault->lock();
    QVERIFY(m_vault->quickUnlockReady());
    bootTimeOffsetSeconds = 6 * HourSeconds;
    QVERIFY(!m_vault->quickUnlockReady());

    unlock(Password);
    m_vault->lock();
    QVERIFY(m_vault->quickUnlockReady());
}

void QuickUnlockTest::aShorterLimitCountsFromTheMasterPassword()
{
    enable(6);
    m_vault->lock();
    bootTimeOffsetSeconds = 2 * HourSeconds;
    unlockWithPin(Pin);
    QVERIFY(!m_vault->setQuickUnlockHours(24, Password));
    QVERIFY(m_vault->setQuickUnlockHours(1));
    waitForSave();
    m_vault->lock();
    QVERIFY(!m_vault->quickUnlockReady());
}

void QuickUnlockTest::aRestartAsksForTheMasterPassword()
{
    enable(6);
    m_vault->lock();
    m_vault.reset(new Vault);
    QCOMPARE(m_vault->databaseName(), Name);
    QVERIFY(!m_vault->quickUnlockReady());
    unlock(Password);
    QCOMPARE(m_vault->quickUnlockHours(), 6);
    m_vault->lock();
    unlockWithPin(Pin);
    QCOMPARE(m_vault->state(), Vault::Unlocked);
}

void QuickUnlockTest::anotherDatabaseEndsThePin()
{
    enable(6);
    m_vault->lock();
    m_vault->createDatabase(QStringLiteral("Other"), Password, Vault::KdfStandard);
    waitFor(Vault::Unlocked);
    QCOMPARE(m_vault->quickUnlockHours(), 0);
    m_vault->lock();
    QVERIFY(!m_vault->quickUnlockReady());

    m_vault->setDatabaseName(Name);
    QVERIFY(!m_vault->quickUnlockReady());
    unlock(Password);
    m_vault->lock();
    QVERIFY(m_vault->quickUnlockReady());
    m_vault->setDatabaseName(QStringLiteral("Other"));
    QVERIFY(!m_vault->quickUnlockReady());
}

void QuickUnlockTest::turningItOffEndsThePin()
{
    enable(6);
    QVERIFY(m_vault->disableQuickUnlock());
    waitForSave();
    m_vault->lock();
    QVERIFY(!m_vault->quickUnlockReady());
    unlock(Password);
    QCOMPARE(m_vault->quickUnlockHours(), 0);
}

void QuickUnlockTest::aSimplePinIsRefused()
{
    QVERIFY(m_vault->isAcceptablePin(Pin));
    QVERIFY(!m_vault->isAcceptablePin(QStringLiteral("123456")));
    QSignalSpy failed(m_vault.data(), &Vault::setPinFailed);
    QVERIFY(m_vault->setPin(QStringLiteral("123456"), 6, Password));
    QVERIFY(failed.wait(TimeoutMs));
    QVERIFY(!m_vault->saving());
    QCOMPARE(m_vault->quickUnlockHours(), 0);
}

void QuickUnlockTest::aLockWhileThePinIsChangedWaitsForIt()
{
    enable(6);
    QVERIFY(m_vault->setPin(NewPin, 6, Password));
    QVERIFY(!m_vault->disableQuickUnlock());
    m_vault->lock();
    waitFor(Vault::Locked);
    QCOMPARE(m_vault->error(), Vault::NoError);
    unlockWithPin(NewPin);
    QCOMPARE(m_vault->state(), Vault::Unlocked);
}

void QuickUnlockTest::closingWhileThePinIsChangedKeepsTheFile()
{
    enable(6);
    QVERIFY(m_vault->setPin(NewPin, 6, Password));
    m_vault.reset();
    QCOMPARE(QThreadPool::globalInstance()->activeThreadCount(), 0);
    m_vault.reset(new Vault);
    unlock(Password);
    m_vault->lock();
    unlockWithPin(Pin);
    QCOMPARE(m_vault->state(), Vault::Unlocked);
}

void QuickUnlockTest::aPinIsNotSetDuringASave()
{
    QVariantMap fields;
    fields.insert(QStringLiteral("Title"), QStringLiteral("Added"));
    QVERIFY(m_vault->addEntry(QString(), fields));
    QVERIFY(!m_vault->setPin(Pin, 6, Password));
    waitForSave();
    QCOMPARE(m_vault->quickUnlockHours(), 0);
}

void QuickUnlockTest::theDatabaseIsUsableWhileThePinIsLoaded()
{
    enable(6);
    m_vault->lock();
    m_vault->unlock(Password);
    waitFor(Vault::Unlocked);
    QVERIFY(m_vault->loadingQuickUnlock());
    QVERIFY(!m_vault->setPin(NewPin, 6, Password));
    QVERIFY(!m_vault->disableQuickUnlock());
    QVariantMap fields;
    fields.insert(QStringLiteral("Title"), QStringLiteral("Added"));
    QVERIFY(m_vault->addEntry(QString(), fields));
    waitForSave();
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->quickUnlockHours(), 6, TimeoutMs);
    m_vault->lock();
    unlockWithPin(Pin);
    QCOMPARE(m_vault->state(), Vault::Unlocked);
}

void QuickUnlockTest::aLockWhileThePinIsLoadedKeepsThePin()
{
    enable(6);
    m_vault->lock();
    m_vault->unlockWithPin(Pin);
    waitFor(Vault::Unlocked);
    QVERIFY(m_vault->loadingQuickUnlock());
    m_vault->lock();
    QVERIFY(!m_vault->database());
    waitFor(Vault::Locked);
    unlockWithPin(Pin);
    QCOMPARE(m_vault->state(), Vault::Unlocked);

    // Closing the app meanwhile is safe as well.
    m_vault->lock();
    m_vault->unlockWithPin(Pin);
    waitFor(Vault::Unlocked);
    m_vault.reset();
}

void QuickUnlockTest::thePinExpiresDuringTheUnlock()
{
    enable(1);
    m_vault->lock();
    m_vault->unlockWithPin(Pin);
    QCOMPARE(m_vault->state(), Vault::Unlocking);
    bootTimeOffsetSeconds = HourSeconds;
    waitFor(Vault::Locked);
    QVERIFY(!m_vault->quickUnlockReady());
    unlock(Password);
    QCOMPARE(m_vault->state(), Vault::Unlocked);
}

void QuickUnlockTest::settingAPinNeedsTheMasterPassword()
{
    QVERIFY(m_vault->isMasterPassword(Password));
    QVERIFY(!m_vault->isMasterPassword(QStringLiteral("wrong")));
    QVERIFY(!m_vault->isMasterPassword(QString()));
    QVERIFY(!m_vault->setPin(Pin, 6, QString()));
    QVERIFY(!m_vault->setPin(Pin, 6, QStringLiteral("wrong")));
    QVERIFY(!m_vault->saving());

    // Neither does a session opened with the PIN allow another one.
    enable(6);
    m_vault->lock();
    QVERIFY(!m_vault->isMasterPassword(Password));
    unlockWithPin(Pin);
    QVERIFY(!m_vault->setPin(NewPin, 12, Pin));
}

void QuickUnlockTest::aLongerLimitNeedsTheMasterPassword()
{
    enable(1);
    m_vault->lock();
    bootTimeOffsetSeconds = HourSeconds - 60;
    unlockWithPin(Pin);
    QVERIFY(!m_vault->setQuickUnlockHours(12));
    QVERIFY(!m_vault->setQuickUnlockHours(12, QStringLiteral("wrong")));
    QCOMPARE(m_vault->quickUnlockHours(), 1);

    // With it, the limit starts again.
    QVERIFY(m_vault->setQuickUnlockHours(12, Password));
    waitForSave();
    m_vault->lock();
    bootTimeOffsetSeconds = 12 * HourSeconds;
    QVERIFY(m_vault->quickUnlockReady());
    bootTimeOffsetSeconds = 13 * HourSeconds;
    QVERIFY(!m_vault->quickUnlockReady());
}

void QuickUnlockTest::anIncompletePinKeepsTheAttempt()
{
    enable(6);
    m_vault->lock();
    unlockWithPin(QStringLiteral("27182"));
    unlockWithPin(QString());
    QVERIFY(m_vault->quickUnlockReady());
    unlockWithPin(Pin);
    QCOMPARE(m_vault->state(), Vault::Unlocked);
}

void QuickUnlockTest::aSimplePatternIsAWrongPin()
{
    enable(6);
    m_vault->lock();
    unlockWithPin(QStringLiteral("123456"));
    QCOMPARE(m_vault->state(), Vault::Locked);
    QCOMPARE(m_vault->error(), Vault::WrongPin);
    QVERIFY(!m_vault->quickUnlockReady());
}

void QuickUnlockTest::aPinThatWasNotSavedOpensNothing()
{
    enable(6);
    // A file in place of the backup directory keeps saves from working.
    const QString backups = Databases::backupDirectory();
    const QString aside = backups + QStringLiteral("-aside");
    QVERIFY(QFile::rename(backups, aside));
    QFile block(backups);
    QVERIFY(block.open(QIODevice::WriteOnly));
    QSignalSpy failed(m_vault.data(), &Vault::saveFailed);
    QVERIFY(m_vault->setPin(NewPin, 6, Password));
    QVERIFY(failed.wait(TimeoutMs));
    m_vault->lock();
    QVERIFY(!m_vault->quickUnlockReady());
    QCOMPARE(m_vault->error(), Vault::ChangesDiscarded);
}

QString QuickUnlockTest::copyWithKeyFile(const QByteArray &keyFile)
{
    const QString copy = m_home->filePath(QStringLiteral("copy.kdbx"));
    const QString keyPath = m_home->filePath(QStringLiteral("photo.jpg"));
    QFile file(keyPath);
    if (!QFile::copy(Databases::databasePath(Name), copy) || !file.open(QIODevice::WriteOnly)
        || file.write(keyFile) != keyFile.size())
        return QString();
    file.close();
    keepassxc({QStringLiteral("db-edit"), QStringLiteral("-q"), QStringLiteral("--set-key-file"),
               keyPath, copy}, {Password});
    m_vault->lock();
    m_vault->setSourcePath(copy);
    m_vault->setSourceKeyFilePath(keyPath);
    return copy;
}

void QuickUnlockTest::aPhotoCanBeTheKeyFile()
{
    QByteArray photo("\xff\xd8\xff\xe0", 4);
    while (photo.size() < 5 * 1024 * 1024)
        photo += QCryptographicHash::hash(photo.right(32), QCryptographicHash::Sha256);
    const QString copy = copyWithKeyFile(photo);
    QVERIFY(!copy.isEmpty());
    // KeePassXC wants the key file now.
    QVERIFY(keepassxc({QStringLiteral("ls"), QStringLiteral("-q"), copy}, {Password}).isEmpty());

    const QString name = QStringLiteral("Photo");
    m_vault->addDatabase(name, Password, Vault::KdfStandard);
    QTRY_VERIFY_WITH_TIMEOUT(m_vault->state() != Vault::Unlocking, TimeoutMs);
    QCOMPARE(m_vault->error(), Vault::NoError);
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    QCOMPARE(readFile(Databases::keyFilePath(name)), photo);

    enable(6);
    m_vault->lock();
    unlock(Password);
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    m_vault->lock();
    unlockWithPin(Pin);
    QCOMPARE(m_vault->state(), Vault::Unlocked);
}

void QuickUnlockTest::aKeyFileThatIsTooLargeIsNamed()
{
    const QByteArray video(m_vault->maxKeyFileMegabytes() * 1024 * 1024 + 1, 'v');
    QVERIFY(!copyWithKeyFile(video).isEmpty());
    const QString name = QStringLiteral("Video");
    m_vault->addDatabase(name, Password, Vault::KdfStandard);
    QTRY_VERIFY_WITH_TIMEOUT(m_vault->state() != Vault::Unlocking, TimeoutMs);
    QCOMPARE(m_vault->state(), Vault::Locked);
    QCOMPARE(m_vault->error(), Vault::KeyFileTooLarge);
    QVERIFY(!Databases::exists(name));
    QVERIFY(!Databases::hasKeyFile(name));
}

void QuickUnlockTest::anAddedDatabaseLosesItsPin()
{
    enable(6);
    const QString copy = m_home->filePath(QStringLiteral("copy.kdbx"));
    QVERIFY(QFile::copy(Databases::databasePath(Name), copy));
    m_vault->lock();
    m_vault->setSourcePath(copy);
    m_vault->addDatabase(QStringLiteral("Added"), Password, Vault::KdfStandard);
    waitFor(Vault::Unlocked);
    QCOMPARE(m_vault->quickUnlockHours(), 0);
    waitForSave();
    m_vault->lock();
    QVERIFY(!m_vault->quickUnlockReady());
    unlock(Password);
    QCOMPARE(m_vault->quickUnlockHours(), 0);
}

void QuickUnlockTest::anAddedDatabaseHasNoPinWhenTheAppClosesMeanwhile()
{
    enable(6);
    const QString copy = m_home->filePath(QStringLiteral("copy.kdbx"));
    QVERIFY(QFile::copy(Databases::databasePath(Name), copy));
    m_vault->lock();
    m_vault->setSourcePath(copy);
    m_vault->addDatabase(QStringLiteral("Added"), Password, Vault::KdfStandard);
    m_vault.reset(new Vault);
    m_vault->setDatabaseName(QStringLiteral("Added"));
    QCOMPARE(m_vault->databaseName(), QStringLiteral("Added"));
    unlock(Password);
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    QCOMPARE(m_vault->quickUnlockHours(), 0);
}

void QuickUnlockTest::worksWithAKeyFile()
{
    const QString fixtures = QStringLiteral(FIXTURES);
    const QString password = QStringLiteral("sailvault-fixture");
    m_vault->lock();
    m_vault->setSourcePath(fixtures + QStringLiteral("/kdbx4-aes-aeskdf-keyfile.kdbx"));
    m_vault->setSourceKeyFilePath(fixtures + QStringLiteral("/fixture.keyx"));
    m_vault->addDatabase(QStringLiteral("Key file"), password, Vault::KdfStandard);
    waitFor(Vault::Unlocked);
    QVERIFY(!m_vault->isMasterPassword(Password));
    QVERIFY(m_vault->setPin(Pin, 6, password));
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->quickUnlockHours(), 6, TimeoutMs);
    waitForSave();
    m_vault->lock();
    unlockWithPin(Pin);
    QCOMPARE(m_vault->state(), Vault::Unlocked);
}

void QuickUnlockTest::aLockDuringAPinUnlockEndsThePin()
{
    enable(6);
    m_vault->lock();
    m_vault->unlockWithPin(Pin);
    QCOMPARE(m_vault->state(), Vault::Unlocking);
    m_vault->lock();
    QCOMPARE(m_vault->state(), Vault::Locked);
    QVERIFY(!m_vault->quickUnlockReady());
}

void QuickUnlockTest::deletingTheDatabaseEndsThePin()
{
    enable(6);
    m_vault->lock();
    QVERIFY(m_vault->removeDatabase(Name));
    QVERIFY(!m_vault->quickUnlockReady());
}

void QuickUnlockTest::thePinCountsFromTheEntryOfTheMasterPassword()
{
    enable(6);
    m_vault->lock();
    m_vault->unlock(Password);
    QCOMPARE(m_vault->state(), Vault::Unlocking);
    bootTimeOffsetSeconds = 6 * HourSeconds;
    waitFor(Vault::Unlocked);
    m_vault->lock();
    waitFor(Vault::Locked);
    QVERIFY(!m_vault->quickUnlockReady());
}

void QuickUnlockTest::thePinExpiresWhileItIsLoaded()
{
    enable(6);
    m_vault->lock();
    m_vault->unlockWithPin(Pin);
    waitFor(Vault::Unlocked);
    QVERIFY(m_vault->loadingQuickUnlock());
    bootTimeOffsetSeconds = 6 * HourSeconds;
    m_vault->lock();
    waitFor(Vault::Locked);
    QVERIFY(!m_vault->quickUnlockReady());
}

void QuickUnlockTest::aMissingOrDamagedFileUsesUpTheAttempt()
{
    enable(6);
    const QString path = Databases::databasePath(Name);
    const QString aside = path + QStringLiteral("-aside");
    m_vault->lock();
    QVERIFY(QFile::rename(path, aside));
    unlockWithPin(Pin);
    QCOMPARE(m_vault->error(), Vault::FileUnreadable);
    QVERIFY(!m_vault->quickUnlockReady());

    QVERIFY(QFile::copy(aside, path));
    unlock(Password);
    m_vault->lock();
    QVERIFY(m_vault->quickUnlockReady());
    QFile file(path);
    QVERIFY(file.open(QIODevice::WriteOnly));
    file.write("not a database");
    file.close();
    unlockWithPin(Pin);
    QCOMPARE(m_vault->state(), Vault::Locked);
    QVERIFY(!m_vault->quickUnlockReady());
}

void QuickUnlockTest::aDoubleTapIsOneAttempt()
{
    enable(6);
    m_vault->lock();
    m_vault->unlockWithPin(QStringLiteral("271829"));
    m_vault->unlockWithPin(Pin);
    m_vault->unlock(Password);
    waitFor(Vault::Locked);
    QCOMPARE(m_vault->error(), Vault::WrongPin);
    QVERIFY(!m_vault->quickUnlockReady());
}

void QuickUnlockTest::thePinIsAppliedOnlyWhenNoTaskReadsTheDatabase()
{
    enable(6);
    m_vault->lock();
    m_vault->unlock(Password);
    waitFor(Vault::Unlocked);
    QVERIFY(m_vault->loadingQuickUnlock());
    bool appliedWhileBusy = false;
    connect(m_vault.data(), &Vault::quickUnlockChanged, this, [&] {
        appliedWhileBusy |= m_vault->busy() && m_vault->quickUnlockHours() > 0;
    });
    // Its key derivation follows the one of the settings.
    QVERIFY(m_vault->addEntry(QString(), title(QStringLiteral("Added"))));
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->quickUnlockHours(), 6, TimeoutMs);
    QVERIFY(!appliedWhileBusy);
    QVERIFY(!m_vault->busy());
}

void QuickUnlockTest::showsThatALockWaits()
{
    enable(6);
    m_vault->lock();
    QVERIFY(!m_vault->locking());
    m_vault->unlock(Password);
    waitFor(Vault::Unlocked);
    m_vault->lock();
    QVERIFY(m_vault->locking());
    waitFor(Vault::Locked);
    QVERIFY(!m_vault->locking());
    QVERIFY(m_vault->quickUnlockReady());
}

void QuickUnlockTest::settingsThatDoNotCountAreRemoved()
{
    enable(6);
    m_vault->lock();
    // Another program changes the master password and keeps the settings.
    const QString path = Databases::databasePath(Name);
    const QString newPassword = QStringLiteral("another made-up password");
    keepassxc({QStringLiteral("db-edit"), QStringLiteral("-q"), QStringLiteral("--set-password"),
               path},
              {Password, newPassword, newPassword});
    const QByteArray key = "SailVault/Local/QuickUnlock";
    const QStringList exporting{QStringLiteral("export"), QStringLiteral("-q"), path};
    QVERIFY(keepassxc(exporting, {newPassword}).contains(key));

    QSignalSpy saved(m_vault.data(), &Vault::saved);
    unlock(newPassword);
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    QCOMPARE(m_vault->quickUnlockHours(), 0);
    waitForSave();
    QCOMPARE(saved.count(), 1);
    const QByteArray content = keepassxc(exporting, {newPassword});
    QVERIFY(content.contains("KeePassFile"));
    QVERIFY(!content.contains(key));
}

void QuickUnlockTest::anOlderCopyDoesNotBringThePinBack()
{
    enable(6);
    const QString copy = m_home->filePath(QStringLiteral("copy.kdbx"));
    QVERIFY(QFile::copy(Databases::databasePath(Name), copy));
    QVERIFY(m_vault->disableQuickUnlock());
    waitForSave();
    QSignalSpy merged(m_vault.data(), &Vault::mergeFinished);
    m_vault->mergeFile(copy);
    QVERIFY(merged.wait(TimeoutMs));
    waitForSave();
    m_vault->lock();
    unlock(Password);
    QCOMPARE(m_vault->quickUnlockHours(), 0);
}

void QuickUnlockTest::aCopyWithoutThePhoneHasNoPin()
{
    enable(6);
    const QString path = Databases::deviceSecretPath();
    const QByteArray secret = readFile(path);
    QCOMPARE(secret.size(), int(SV_DEVICE_SECRET_LENGTH));
    QCOMPARE(QFile::permissions(path)
                 & (QFile::ReadGroup | QFile::WriteGroup | QFile::ReadOther | QFile::WriteOther),
             QFile::Permissions());

    // Another PIN and another database keep it, or the first PIN would end.
    QVERIFY(m_vault->setPin(NewPin, 6, Password));
    waitForSave();
    QCOMPARE(readFile(path), secret);
    m_vault->lock();
    unlockWithPin(NewPin);
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    m_vault->lock();

    // As on another phone: the PIN is off, its settings are removed, and a
    // new one can be set.
    QVERIFY(QFile::remove(path));
    unlock(Password);
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    QCOMPARE(m_vault->quickUnlockHours(), 0);
    waitForSave();
    enable(6);
    QVERIFY(readFile(path) != secret);
    m_vault->lock();
    unlockWithPin(Pin);
    QCOMPARE(m_vault->state(), Vault::Unlocked);
}

void QuickUnlockTest::aDamagedDeviceSecretIsReplaced()
{
    enable(6);
    m_vault->lock();
    QFile file(Databases::deviceSecretPath());
    for (const int size : {5, 500}) {
        QVERIFY(file.open(QIODevice::WriteOnly));
        file.write(QByteArray(size, 'x'));
        file.close();
        unlock(Password);
        QCOMPARE(m_vault->state(), Vault::Unlocked);
        QCOMPARE(m_vault->quickUnlockHours(), 0);
        waitForSave();
        enable(6);
        m_vault->lock();
        unlockWithPin(Pin);
        QCOMPARE(m_vault->state(), Vault::Unlocked);
        m_vault->lock();
    }
}

void QuickUnlockTest::anUnreadableDeviceSecretKeepsTheSettings()
{
    enable(6);
    m_vault->lock();
    const QString path = Databases::deviceSecretPath();
    const QString aside = path + QStringLiteral("-aside");
    QVERIFY(QFile::rename(path, aside));
    QVERIFY(QDir().mkdir(path));
    unlock(Password);
    QCOMPARE(m_vault->quickUnlockHours(), 0);
    QVERIFY(!m_vault->saving());
    QSignalSpy failed(m_vault.data(), &Vault::setPinFailed);
    QVERIFY(m_vault->setPin(NewPin, 6, Password));
    QVERIFY(failed.wait(TimeoutMs));
    m_vault->lock();

    QVERIFY(QDir().rmdir(path));
    QVERIFY(QFile::rename(aside, path));
    unlock(Password);
    QCOMPARE(m_vault->quickUnlockHours(), 6);
}

void QuickUnlockTest::aDanglingDeviceSecretKeepsTheSettings()
{
    enable(6);
    m_vault->lock();
    const QString path = Databases::deviceSecretPath();
    const QString aside = path + QStringLiteral("-aside");
    QVERIFY(QFile::rename(path, aside));
    QVERIFY(QFile::link(m_home->filePath(QStringLiteral("missing")), path));
    unlock(Password);
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    QCOMPARE(m_vault->quickUnlockHours(), 0);
    QVERIFY(!m_vault->saving());
    m_vault->lock();

    QVERIFY(QFile::remove(path));
    QVERIFY(QFile::rename(aside, path));
    unlock(Password);
    QCOMPARE(m_vault->quickUnlockHours(), 6);
}

void QuickUnlockTest::failedSavesKeepTheBackups()
{
    enable(6);
    for (int i = 0; i < 3; ++i) {
        QVariantMap fields;
        fields.insert(QStringLiteral("Title"), QString::number(i));
        QVERIFY(m_vault->addEntry(QString(), fields));
        waitForSave();
    }
    m_vault->lock();
    const QDir backups(Databases::backupDirectory());
    const QStringList before = backups.entryList(QDir::Files, QDir::Name);
    QCOMPARE(before.size(), 3);
    const QByteArray content = readFile(Databases::databasePath(Name));

    // Without the secret, every unlock saves to remove the settings.
    QVERIFY(QFile::remove(Databases::deviceSecretPath()));
    QSignalSpy failed(m_vault.data(), &Vault::saveFailed);
    QVERIFY(limitFileSize(1000));
    for (int i = 1; i <= 3; ++i) {
        unlock(Password);
        QTRY_COMPARE_WITH_TIMEOUT(failed.count(), i, TimeoutMs);
        m_vault->lock();
        waitFor(Vault::Locked);
    }
    QVERIFY(limitFileSize(RLIM_INFINITY));
    QCOMPARE(readFile(Databases::databasePath(Name)), content);
    QCOMPARE(backups.entryList(QDir::Files, QDir::Name), before);

    unlock(Password);
    waitForSave();
    // That version was unlocked, so it is also kept apart.
    const QString opened = Name + QStringLiteral("-opened.kdbx");
    const QStringList after = backups.entryList(QDir::Files, QDir::Name);
    QCOMPARE(after.size(), 4);
    QCOMPARE(after.mid(0, 2), before.mid(1));
    QCOMPARE(readFile(backups.filePath(after.at(2))), content);
    QCOMPARE(after.last(), opened);
    QCOMPARE(readFile(backups.filePath(opened)), content);
}

QTEST_MAIN(QuickUnlockTest)
#include "tst_quickunlock.moc"
