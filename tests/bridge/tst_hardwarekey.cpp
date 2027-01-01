// Databases with a hardware key through the real Vault, Sync and core,
// against an NFC service and a software key on a private D-Bus: every
// contact is used completely or not at all, no change is lost while the key
// is missing, and the NFC service gets everything back.
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QGuiApplication>
#include <QRegularExpression>
#include <QScopedPointer>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QtTest>

#include <memory>

#include <sys/syscall.h>
#include <unistd.h>

#include "databases.h"
#include "fakenextcloud.h"
#include "fakenfc.h"
#include "importer.h"
#include "nfckey.h"
#include "sync.h"
#include "vault.h"

namespace {

const int TimeoutMs = 30000;
const int KeyWaitMs = 1500;
const int Slot = 2;
// For the device, twice, and for a save, twice.
const int SaveChallenges = 4;
// For the device, twice, and for the file.
const int UnlockChallenges = 3;
const QString Name = QStringLiteral("Test");
const QString Password = QStringLiteral("sailvault-fixture");
const QString Pin = QStringLiteral("271828");
const QString Fixtures = QStringLiteral(FIXTURES) + QLatin1Char('/');
const QString KeyFixture = Fixtures + QStringLiteral("kdbx4-hardware-key.kdbx");

const int MinuteSeconds = 60;

int bootTimeOffsetSeconds = 0;

QByteArray readFile(const QString &path)
{
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
}

bool writeFile(const QString &path, const QByteArray &data)
{
    QFile file(path);
    return file.open(QIODevice::WriteOnly) && file.write(data) == data.size();
}

void useHome(const QString &path)
{
    qputenv("XDG_DATA_HOME", QFile::encodeName(path + QStringLiteral("/data")));
    qputenv("XDG_CONFIG_HOME", QFile::encodeName(path + QStringLiteral("/config")));
}

// The software key the fixtures were made with: RFC 2202, case 1.
FakeKey fixtureKey()
{
    FakeKey key;
    key.secrets.insert(Slot, QByteArray(20, '\x0b'));
    return key;
}

FakeKey otherKey()
{
    FakeKey key;
    key.secrets.insert(Slot, QByteArray(20, '\x0c'));
    return key;
}

// A weak password, so that the password report lists the entry.
QVariantMap entry(const QString &title)
{
    QVariantMap fields;
    fields.insert(QStringLiteral("Title"), title);
    fields.insert(QStringLiteral("Password"), QStringLiteral("pin1"));
    return fields;
}

QStringList titlesOf(Vault &vault)
{
    QStringList titles;
    QSignalSpy finished(&vault, &Vault::passwordReportFinished);
    if (vault.startPasswordReport() && finished.wait(TimeoutMs)) {
        for (const QVariant &item : finished.first().first().toList())
            titles.append(item.toMap().value(QStringLiteral("title")).toString());
    }
    return titles;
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

class HardwareKeyTest : public QObject
{
    Q_OBJECT

private slots:
    void initTestCase();
    void init();
    void cleanup();

    // The conversation over NFC.
    void answersARequestInOneContact();
    void findsTheApplicationOfAKey_data();
    void findsTheApplicationOfAKey();
    void usesAKeyThatAlreadyLiesThere();
    void worksWithoutTheServicesParameters();
    void saysWhatWentWrong_data();
    void saysWhatWentWrong();
    void aWaitEndsWhenNfcIsSwitchedOff();
    void neverContinuesWithAKeyThatArrivedLater();
    void cancellingGivesEverythingBack_data();
    void cancellingGivesEverythingBack();
    void deletingGivesEverythingBack();
    void aSecondRequestReplacesTheFirst();
    void aLateReplyIsStillGivenBack();
    void theServiceRestartsDuringAWait();
    void onlyTheFirstOfSeveralTagsIsUsed();

    // Unlocking and adding.
    void addsAndUnlocks_data();
    void addsAndUnlocks();
    void theOtherSlotOpensTheDatabase();
    void failedUnlocks_data();
    void failedUnlocks();
    void aPasswordWaitsThreeMinutesAtMost_data();
    void aPasswordWaitsThreeMinutesAtMost();
    void anAnswerAfterThreeMinutesDoesNotUnlock();
    void aSlipDoesNotCostThePassword();
    void slipsDoNotGoOnForever();
    void aRefusedAddStoresNothing();
    void aKdbx3FileWithAKeyIsRefused();
    void cancellingAnUnlock();
    void aLockEndsAnUnlock();
    void closingEndsAnUnlock();
    void leavingTheForegroundEndsAnUnlock();
    void changingTheSlot();
    void deletingTheDatabaseForgetsItsSlot();
    void databasesWithoutAKeyNeedNoNfc();

    // Saving and locking.
    void everySaveAsksForTheKey();
    void puttingTheSaveOffCollectsChanges();
    void aFailedWriteIsTriedAgainOnRequest();
    void aLockByHandOffersToSave_data();
    void aLockByHandOffersToSave();
    void aLockByHandAsksOnlyForUnsavedChanges();
    void aLockByHandDuringASaveWaitsForIt();
    void aLockByHandDuringAMergePrompt_data();
    void aLockByHandDuringAMergePrompt();
    void aLockByHandWhileAPinIsSetOffersToSave();
    void anAutomaticLockDiscards_data();
    void anAutomaticLockDiscards();
    void quittingSaysWhatWasLost_data();
    void quittingSaysWhatWasLost();
    void anAutomaticLockIsReportedAfterARestart();
    void lostChangesBelongToTheirDatabase();
    void savedChangesAreNotReportedAsLost();
    void aFailedSaveIsReportedAfterTheAppWasKilled();
    void aSaveCutOffWithoutAKeyIsReported();
    void changesOfTheAppItselfWaitQuietly();
    void anotherKeyDoesNotSave();
    void unequalAnswersDoNotSave();
    void aFailedContactKeepsThePrompt();
    void nfcIsUsedOnlyWhileThePromptIsShown();
    void changesDuringAPromptAreMadeAfterwards();
    void aPassedDeadlineWinsOverAWaitingChange();
    void waitingChangesKeepTheirOrder();
    void closingDuringAPrompt();
    void anImportWaitsForTheKey_data();
    void anImportWaitsForTheKey();

    // The version that was opened last.
    void aWrongAnswerCostsNoVersionThatOpened_data();
    void aWrongAnswerCostsNoVersionThatOpened();
    void aPinUnlockProvesTheFileToo();
    void databasesWithoutAKeyKeepItToo();
    void shortSessionsFillTheRotation_data();
    void shortSessionsFillTheRotation();
    void aMistakenRestoreCanBeUndone_data();
    void aMistakenRestoreCanBeUndone();
    void aFailedRestoreChangesNothing();
    void aFailedSecondRestoreKeepsTheReplacedVersion();
    void bringingBackKeepsTheRotation();
    void aRestoreCutOffLosesNoVersion();
    void aRestoreThatCannotKeepThePresentFileIsUndone();
    void addingUnderATakenNameChangesNothing();
    void failedWritesKeepTheRotation();
    void aFileChangedElsewhereKeepsItsOwnBackup();
    void aRewriteWithoutAKeyKeepsNoOriginal_data();
    void aRewriteWithoutAKeyKeepsNoOriginal();
    void aFailedAddLeavesNoVersion();
    void anAddedFileThatIsRewrittenKeepsItsOriginal();
    void aRemovedDatabaseLeavesNoVersion();
    void aRestoredVersionMergesWithTheServer_data();
    void aRestoredVersionMergesWithTheServer();

    // Copies.
    void mergesAFileThatNeedsTheKey();
    void aMergeAlsoSavesWhatWasPutOff_data();
    void aMergeAlsoSavesWhatWasPutOff();
    void mergesAFileWithAnotherKey();
    void cancellingAFileMerge();
    void aLockEndsAMergePrompt();
    void mergesAFileWithItsOwnKey();
    void mergesAFileWithTheKeyIntoADatabaseWithoutOne();
    void syncsAChangedCopy();
    void aSetupWaitsForABusyVault();
    void aSyncDoesNotAskForASaveThatWasPutOff();
    void aSyncWithAnotherKeyAsksOnlyOnRequest();
    void aRefusedSyncAsksOnlyOnRequest();
    void aSyncThatCannotSaveNeedsTheKey();
    void aRefusedSaveEndsTheSyncThatWasDue();

    // With a PIN.
    void aPinAndTheKeyReopenTheDatabase();
    void aKeyAloneLeavesNothingForAPin_data();
    void aKeyAloneLeavesNothingForAPin();
    void aWrongPinEndsThePin();
    void anotherKeyEndsThePin();
    void withoutTheKeyThePinKeepsItsAttempt_data();
    void withoutTheKeyThePinKeepsItsAttempt();
    void thePinExpiresWhileThePhoneWaits();

private:
    NfcKey::Access access(int waitMs = KeyWaitMs);
    CoreKeyRequest request(bool forSave = true);
    // Starts the vault again, as after closing the app.
    void restart(int waitMs = KeyWaitMs);
    void add(const QString &file = KeyFixture, const QString &password = Password,
             const QString &keyFile = QString(), int slot = Slot);
    void waitUntilDecided();
    void waitUntilSaved();
    void waitUntilIdle();
    void unlock();
    // Leaves the change to the prompt for the key.
    void change(const QString &title);
    // Holds the key to the phone for it.
    void addEntry(const QString &title);
    // The same for a database without a hardware key.
    void addEntryWithoutKey(const QString &title);
    void create(const QString &name = Name);
    QStringList rotation() const;
    QByteArray openedVersion() const;
    QByteArray replacedVersion() const;
    void enablePin();
    void answerPrompt();
    void setUpSync();
    // Another device with the same key adds an entry to file.
    QByteArray withEntry(const QByteArray &file, const QString &title);
    QStringList titlesIn(const QByteArray &file);
    QByteArray elsewhere(const QByteArray &file, const QString &title, QStringList *titles);
    QByteArray localFile() const;
    bool everythingGivenBack() const;

    PrivateBus m_bus;
    int m_connections = 0;
    QScopedPointer<QTemporaryDir> m_directory;
    QScopedPointer<FakeNfc> m_nfc;
    QScopedPointer<Vault> m_vault;
    QScopedPointer<Sync> m_sync;
    int m_devices = 0;
};

void HardwareKeyTest::initTestCase()
{
    QVERIFY(m_bus.start());
}

void HardwareKeyTest::init()
{
    bootTimeOffsetSeconds = 0;
    fakeNextcloud = FakeNextcloud();
    m_directory.reset(new QTemporaryDir);
    QVERIFY(m_directory->isValid());
    useHome(m_directory->filePath(QStringLiteral("phone")));
    m_nfc.reset(new FakeNfc);
    QVERIFY(m_nfc->start(m_bus.connect(QStringLiteral("nfc-%1").arg(++m_connections))));
    restart();
}

void HardwareKeyTest::cleanup()
{
    m_sync.reset();
    m_vault.reset();
    if (m_nfc && !QTest::currentTestFailed())
        QTRY_VERIFY(everythingGivenBack());
    m_nfc.reset();
    m_directory.reset();
}

NfcKey::Access HardwareKeyTest::access(int waitMs)
{
    NfcKey::Access access;
    access.bus = [this] { return m_bus.connect(QStringLiteral("app")); };
    access.waitMs = waitMs;
    return access;
}

bool HardwareKeyTest::everythingGivenBack() const
{
    return m_nfc->acquired == 0 && m_nfc->parametersHeld == 0;
}

CoreKeyRequest HardwareKeyTest::request(bool forSave)
{
    const QByteArray secret(SV_DEVICE_SECRET_LENGTH, 's');
    SvKeyRequest *created = nullptr;
    sv_key_request_new(nullptr, 0, bytePointer(secret), static_cast<size_t>(secret.size()),
                       forSave, &created);
    return CoreKeyRequest(created);
}

void HardwareKeyTest::restart(int waitMs)
{
    m_vault.reset();
    m_vault.reset(new Vault(nullptr, access(waitMs)));
}

void HardwareKeyTest::waitUntilDecided()
{
    QTRY_VERIFY_WITH_TIMEOUT(m_vault->state() != Vault::Unlocking, TimeoutMs);
    QTRY_VERIFY_WITH_TIMEOUT(!m_vault->loadingQuickUnlock(), TimeoutMs);
}

void HardwareKeyTest::waitUntilSaved()
{
    QTRY_VERIFY_WITH_TIMEOUT(!m_vault->saving(), TimeoutMs);
}

void HardwareKeyTest::waitUntilIdle()
{
    QTRY_VERIFY_WITH_TIMEOUT(!m_vault->busy(), TimeoutMs);
}

void HardwareKeyTest::add(const QString &file, const QString &password, const QString &keyFile,
                          int slot)
{
    m_nfc->hold(fixtureKey());
    m_vault->setSourcePath(file);
    m_vault->setSourceKeyFilePath(keyFile);
    m_vault->addDatabase(Name, password, Vault::KdfStandard, slot);
    waitUntilDecided();
    QCOMPARE(m_vault->error(), Vault::NoError);
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    m_nfc->takeAway();
}

void HardwareKeyTest::unlock()
{
    m_nfc->hold(fixtureKey());
    m_vault->unlock(Password);
    waitUntilDecided();
    m_nfc->takeAway();
}

void HardwareKeyTest::change(const QString &title)
{
    QVERIFY(m_vault->addEntry(QString(), entry(title)));
    QVERIFY(m_vault->dirty());
    QVERIFY(!m_vault->saving());
}

void HardwareKeyTest::addEntry(const QString &title)
{
    change(title);
    QCOMPARE(m_vault->keyPrompt(), Vault::KeyToSave);
    answerPrompt();
    QVERIFY(!m_vault->dirty());
}

void HardwareKeyTest::addEntryWithoutKey(const QString &title)
{
    QVERIFY(m_vault->addEntry(QString(), entry(title)));
    waitUntilIdle();
    QVERIFY(!m_vault->dirty());
}

void HardwareKeyTest::create(const QString &name)
{
    m_vault->createDatabase(name, Password, Vault::KdfStandard);
    waitUntilDecided();
    QCOMPARE(m_vault->state(), Vault::Unlocked);
}

QStringList HardwareKeyTest::rotation() const
{
    return QDir(Databases::backupDirectory())
        .entryList(QDir::Files, QDir::Name)
        .filter(QRegularExpression(QStringLiteral("^Test-\\d{8}-\\d{6}-\\d{3}\\.kdbx$")));
}

QByteArray HardwareKeyTest::openedVersion() const
{
    return readFile(Databases::backupDirectory() + QStringLiteral("/Test-opened.kdbx"));
}

QByteArray HardwareKeyTest::replacedVersion() const
{
    return readFile(Databases::backupDirectory() + QStringLiteral("/Test-replaced.kdbx"));
}

void HardwareKeyTest::enablePin()
{
    QVERIFY(m_vault->setPin(Pin, 6, Password));
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyPrompt(), Vault::KeyToSave, TimeoutMs);
    QCOMPARE(m_vault->quickUnlockHours(), 6);
    answerPrompt();
    QVERIFY(!m_vault->dirty());
}

void HardwareKeyTest::answerPrompt()
{
    m_vault->waitForKey();
    QCOMPARE(m_vault->keyState(), Vault::KeyWaiting);
    m_nfc->hold(fixtureKey());
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyPrompt(), Vault::NoKeyPrompt, TimeoutMs);
    waitUntilIdle();
    m_nfc->takeAway();
}

QByteArray HardwareKeyTest::localFile() const
{
    return readFile(Databases::databasePath(Name));
}

QByteArray HardwareKeyTest::elsewhere(const QByteArray &file, const QString &title,
                                      QStringList *titles)
{
    const QString home = m_directory->filePath(QStringLiteral("device-%1").arg(++m_devices));
    const QString path = home + QStringLiteral(".kdbx");
    QByteArray edited;
    useHome(home);
    {
        Vault vault(nullptr, access(TimeoutMs));
        if (writeFile(path, file)) {
            m_nfc->hold(fixtureKey());
            vault.setSourcePath(path);
            vault.addDatabase(Name, Password, Vault::KdfStandard, Slot);
            if (!QTest::qWaitFor([&vault] { return vault.state() == Vault::Unlocked; }, TimeoutMs))
                qWarning("The other device could not open the file");
            if (!title.isEmpty())
                vault.addEntry(QString(), entry(title));
            vault.waitForKey();
            if (!QTest::qWaitFor([&vault] { return !vault.busy(); }, TimeoutMs))
                qWarning("The other device could not save");
            m_nfc->takeAway();
            edited = readFile(Databases::databasePath(Name));
            if (titles)
                *titles = titlesOf(vault);
        }
    }
    useHome(m_directory->filePath(QStringLiteral("phone")));
    return edited;
}

QByteArray HardwareKeyTest::withEntry(const QByteArray &file, const QString &title)
{
    return elsewhere(file, title, nullptr);
}

QStringList HardwareKeyTest::titlesIn(const QByteArray &file)
{
    QStringList titles;
    elsewhere(file, QString(), &titles);
    return titles;
}

void HardwareKeyTest::setUpSync()
{
    m_sync.reset(new Sync(m_vault.data()));
    m_sync->setUpManually(QStringLiteral("https://cloud.example"), QStringLiteral("/Test.kdbx"),
                          QStringLiteral("user"), QStringLiteral("app password"));
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->setupState(), Sync::SetupDone, TimeoutMs);
    QCOMPARE(m_vault->keyPrompt(), Vault::KeyToSave);
    answerPrompt();
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Idle, TimeoutMs);
    QCOMPARE(fakeNextcloud.uploads.size(), 1);
}

// The conversation over NFC.

void HardwareKeyTest::answersARequestInOneContact()
{
    NfcKey key(access());
    QSignalSpy started(&key, &NfcKey::contactStarted);
    int status = -100;
    CoreKeyRequest answered;
    key.ask(request(), Slot, [&](int result, CoreKeyRequest answers) {
        status = result;
        answered = std::move(answers);
    });
    QTRY_COMPARE(m_nfc->requestedParameters, 1);
    QCOMPARE(status, -100);
    m_nfc->hold(fixtureKey());
    QTRY_COMPARE(status, int(SV_OK));
    QVERIFY(answered);
    QCOMPARE(started.count(), 1);
    QCOMPARE(m_nfc->contacts, 1);
    QCOMPARE(m_nfc->challenges.size(), SaveChallenges);
    for (const QByteArray &challenge : m_nfc->challenges)
        QCOMPARE(challenge.size(), int(SV_KEY_CHALLENGE_LENGTH));
    QTRY_VERIFY(everythingGivenBack());
}

void HardwareKeyTest::findsTheApplicationOfAKey_data()
{
    QTest::addColumn<QByteArray>("application");
    QTest::addColumn<QByteArray>("selectAnswer");
    QTest::addColumn<int>("tried");
    QTest::addColumn<int>("expected");
    const QByteArray yubiKey = QByteArray::fromHex("a0000005272001");
    const QByteArray oath = QByteArray::fromHex("a0000005272101");
    const QByteArray fidesmo = QByteArray::fromHex("a0000006170007534eaf01");
    const auto row = [](const char *name, const QByteArray &application, const char *answer,
                        int tried, int expected) {
        QTest::newRow(name) << application << QByteArray::fromHex(answer) << tried << expected;
    };
    row("YubiKey", yubiKey, "050403010500", 1, SV_OK);
    row("Nitrokey", oath, "790304100071080102030405060708" "8f0401020304", 2, SV_OK);
    row("Nitrokey with a PIN", oath, "7903041000" "820108" "8f0401020304", 2, SV_OK);
    row("Fidesmo", fidesmo, "050403010500", 3, SV_OK);
    // What a YubiKey answers whose slots are switched off for NFC.
    row("one-time passwords of a YubiKey", oath, "790305040371080102030405060708", 3,
        StatusNotAKey);
    row("the same with a password", oath,
        "790305040371080102030405060708" "74080102030405060708" "7b0101", 3, StatusNotAKey);
    // The tag of the serial number inside another field.
    row("serial number in the name", oath, "790305040371088f04010203040506", 3, StatusNotAKey);
    row("cut off serial number", oath, "79030410008f040102", 3, StatusNotAKey);
    row("cut off field", oath, "790304100071", 3, StatusNotAKey);
    row("empty answer", yubiKey, "", 3, StatusNotAKey);
}

void HardwareKeyTest::findsTheApplicationOfAKey()
{
    QFETCH(QByteArray, application);
    QFETCH(QByteArray, selectAnswer);
    QFETCH(int, tried);
    QFETCH(int, expected);
    FakeKey held = fixtureKey();
    held.application = application;
    held.selectAnswer = selectAnswer;
    NfcKey key(access());
    QSignalSpy started(&key, &NfcKey::contactStarted);
    int status = -100;
    key.ask(request(), Slot, [&](int result, CoreKeyRequest) { status = result; });
    m_nfc->hold(held);
    QTRY_COMPARE(status, expected);
    QCOMPARE(m_nfc->selections.size(), tried);
    QCOMPARE(started.count(), expected == SV_OK ? 1 : 0);
    // Another application may take a challenge for a command.
    QCOMPARE(m_nfc->challenges.size(), expected == SV_OK ? SaveChallenges : 0);
    QTRY_VERIFY(everythingGivenBack());
}

void HardwareKeyTest::usesAKeyThatAlreadyLiesThere()
{
    m_nfc->hold(fixtureKey());
    NfcKey key(access());
    int status = -100;
    key.ask(request(), Slot, [&](int result, CoreKeyRequest) { status = result; });
    QTRY_COMPARE(status, int(SV_OK));
    QCOMPARE(m_nfc->contacts, 1);
}

void HardwareKeyTest::worksWithoutTheServicesParameters()
{
    m_nfc->hasParameters = false;
    m_nfc->hold(fixtureKey());
    NfcKey key(access());
    int status = -100;
    key.ask(request(), Slot, [&](int result, CoreKeyRequest) { status = result; });
    QTRY_COMPARE(status, int(SV_OK));
}

void HardwareKeyTest::saysWhatWentWrong_data()
{
    QTest::addColumn<QString>("kind");
    QTest::addColumn<int>("expected");
    QTest::newRow("no service") << "no service" << int(StatusNfcUnavailable);
    QTest::newRow("no bus") << "no bus" << int(StatusNfcUnavailable);
    QTest::newRow("no adapter") << "no adapter" << int(StatusNfcUnavailable);
    QTest::newRow("garbled adapters") << "garbled GetAdapters" << int(StatusNfcUnavailable);
    QTest::newRow("garbled state") << "garbled GetEnabled" << int(StatusNfcUnavailable);
    QTest::newRow("switched off") << "switched off" << int(StatusNfcOff);
    QTest::newRow("no key") << "no key" << int(StatusKeyNotFound);
    QTest::newRow("other kind of tag") << "no ISO-DEP" << int(StatusNotAKey);
    QTest::newRow("other card") << "other card" << int(StatusNotAKey);
    QTest::newRow("empty slot") << "empty slot" << int(StatusSlotEmpty);
    QTest::newRow("short answer") << "short answer" << int(StatusSlotEmpty);
    QTest::newRow("long answer") << "long answer" << int(StatusSlotEmpty);
    QTest::newRow("garbled answer") << "garbled Transmit" << int(StatusKeyRemoved);
    QTest::newRow("garbled interfaces") << "garbled GetInterfaces" << int(StatusKeyRemoved);
    QTest::newRow("silent key") << "silent Transmit" << int(StatusKeyRemoved);
    QTest::newRow("used by another program") << "refuses Acquire" << int(StatusKeyRemoved);
    QTest::newRow("moved away at once") << "away 0" << int(StatusKeyRemoved);
    QTest::newRow("moved away later") << "away 3" << int(StatusKeyRemoved);
}

void HardwareKeyTest::saysWhatWentWrong()
{
    QFETCH(QString, kind);
    QFETCH(int, expected);
    FakeKey held = fixtureKey();
    NfcKey::Access nfc = access();
    if (kind == QLatin1String("no service"))
        m_nfc.reset();
    else if (kind == QLatin1String("no bus"))
        nfc.bus = [] { return QDBusConnection(QStringLiteral("not connected")); };
    else if (kind == QLatin1String("no adapter"))
        m_nfc->hasAdapter = false;
    else if (kind == QLatin1String("switched off"))
        m_nfc->enabled = false;
    else if (kind == QLatin1String("no ISO-DEP"))
        held.isoDep = false;
    else if (kind == QLatin1String("other card"))
        held.selectable = false;
    else if (kind == QLatin1String("empty slot"))
        held.secrets.clear();
    else if (kind == QLatin1String("short answer"))
        m_nfc->answerLength = 19;
    else if (kind == QLatin1String("long answer"))
        m_nfc->answerLength = 21;
    else if (kind == QLatin1String("refuses Acquire"))
        m_nfc->refusesAcquire = true;
    else if (kind.startsWith(QLatin1String("garbled ")))
        m_nfc->garbledMethod = kind.mid(8);
    else if (kind.startsWith(QLatin1String("silent ")))
        m_nfc->silentMethod = kind.mid(7);
    else if (kind.startsWith(QLatin1String("away ")))
        m_nfc->takeAwayAt = kind.mid(5).toInt();

    NfcKey key(nfc);
    int status = -100;
    int calls = 0;
    bool answered = false;
    key.ask(request(), Slot, [&](int result, CoreKeyRequest answers) {
        status = result;
        answered = answers != nullptr;
        ++calls;
    });
    QCOMPARE(calls, 0);
    if (m_nfc && kind != QLatin1String("no key"))
        m_nfc->hold(held);
    QTRY_COMPARE_WITH_TIMEOUT(calls, 1, TimeoutMs);
    QCOMPARE(status, expected);
    QVERIFY(!answered);
    if (m_nfc && !m_nfc->refusesAcquire)
        QTRY_VERIFY(everythingGivenBack());
    m_nfc.reset();
    QTest::qWait(50);
    QCOMPARE(calls, 1);
}

void HardwareKeyTest::aWaitEndsWhenNfcIsSwitchedOff()
{
    NfcKey key(access());
    int status = -100;
    key.ask(request(), Slot, [&](int result, CoreKeyRequest) { status = result; });
    QTRY_COMPARE(m_nfc->requestedParameters, 1);
    m_nfc->setEnabled(false);
    QTRY_COMPARE(status, int(StatusNfcOff));
}

void HardwareKeyTest::neverContinuesWithAKeyThatArrivedLater()
{
    NfcKey key(access());
    int status = -100;
    key.ask(request(), Slot, [&](int result, CoreKeyRequest) { status = result; });
    // Another key takes the place of the first between two challenges.
    m_nfc->onChallenge = [this](int index) {
        if (index == 2)
            m_nfc->hold(otherKey());
    };
    m_nfc->hold(fixtureKey());
    QTRY_COMPARE(status, int(StatusKeyRemoved));
    QTest::qWait(100);
    QCOMPARE(m_nfc->contacts, 1);
    QVERIFY(m_nfc->challenges.size() <= 3);
}

void HardwareKeyTest::cancellingGivesEverythingBack_data()
{
    QTest::addColumn<QString>("silentMethod");
    QTest::newRow("before the adapter is known") << "GetAdapters";
    QTest::newRow("while waiting") << "";
    QTest::newRow("before the lock") << "GetInterfaces";
    QTest::newRow("during the conversation") << "Transmit";
}

void HardwareKeyTest::cancellingGivesEverythingBack()
{
    QFETCH(QString, silentMethod);
    m_nfc->silentMethod = silentMethod;
    NfcKey key(access());
    int calls = 0;
    key.ask(request(), Slot, [&](int, CoreKeyRequest) { ++calls; });
    if (!silentMethod.isEmpty())
        m_nfc->hold(fixtureKey());
    QTest::qWait(100);
    key.cancel();
    QTRY_VERIFY(everythingGivenBack());
    m_nfc->silentMethod.clear();
    m_nfc->hold(fixtureKey());
    QTest::qWait(100);
    QCOMPARE(calls, 0);
    QCOMPARE(m_nfc->contacts, 0);
}

void HardwareKeyTest::deletingGivesEverythingBack()
{
    int calls = 0;
    {
        NfcKey key(access());
        key.ask(request(), Slot, [&](int, CoreKeyRequest) { ++calls; });
        // Until the parameters are requested, but their id has not arrived.
        QTRY_COMPARE(m_nfc->requestedParameters, 1);
    }
    QTRY_VERIFY(everythingGivenBack());
    QCOMPARE(calls, 0);
}

void HardwareKeyTest::aSecondRequestReplacesTheFirst()
{
    NfcKey key(access());
    int first = 0;
    int second = 0;
    key.ask(request(true), Slot, [&](int, CoreKeyRequest) { ++first; });
    QTRY_COMPARE(m_nfc->requestedParameters, 1);
    key.ask(request(false), Slot, [&](int, CoreKeyRequest) { ++second; });
    m_nfc->hold(fixtureKey());
    QTRY_COMPARE(second, 1);
    QCOMPARE(first, 0);
    QCOMPARE(m_nfc->challenges.size(), UnlockChallenges - 1);
}

void HardwareKeyTest::aLateReplyIsStillGivenBack()
{
    m_nfc->holdsParametersBack = true;
    NfcKey key(access());
    int status = -100;
    key.ask(request(), Slot, [&](int result, CoreKeyRequest) { status = result; });
    QTRY_COMPARE(status, int(StatusKeyNotFound));
    // Longer than other calls wait for an answer.
    QTest::qWait(3500);
    m_nfc->answerParameters();
    QCOMPARE(m_nfc->parametersHeld, 1);
    QTRY_COMPARE(m_nfc->parametersHeld, 0);
}

void HardwareKeyTest::theServiceRestartsDuringAWait()
{
    NfcKey key(access(TimeoutMs));
    int status = -100;
    key.ask(request(), Slot, [&](int result, CoreKeyRequest) { status = result; });
    QTRY_COMPARE(m_nfc->requestedParameters, 1);
    m_nfc.reset();
    m_nfc.reset(new FakeNfc);
    QVERIFY(m_nfc->start(m_bus.connect(QStringLiteral("nfc-%1").arg(++m_connections))));
    QTest::qWait(100);
    QCOMPARE(status, -100);
    m_nfc->hold(fixtureKey());
    QTRY_COMPARE(status, int(SV_OK));
    QCOMPARE(m_nfc->contacts, 1);
    // What the earlier service gave is not this one's to take back.
    m_nfc->parametersHeld = 0;
}

void HardwareKeyTest::onlyTheFirstOfSeveralTagsIsUsed()
{
    NfcKey key(access());
    int status = -100;
    m_nfc->hold(fixtureKey());
    m_nfc->holdBesides(otherKey());
    key.ask(request(), Slot, [&](int result, CoreKeyRequest) { status = result; });
    QTRY_COMPARE(status, int(SV_OK));
    QCOMPARE(m_nfc->contacts, 1);

    // The second does not take over when the first leaves.
    status = -100;
    m_nfc->onChallenge = [this](int index) {
        if (index == 1)
            m_nfc->takeAwayFirst();
    };
    key.ask(request(), Slot, [&](int result, CoreKeyRequest) { status = result; });
    QTRY_COMPARE(status, int(StatusKeyRemoved));
    QTest::qWait(100);
    QCOMPARE(m_nfc->contacts, 2);
    QVERIFY(m_nfc->challenges.size() <= SaveChallenges + 2);
}

// Unlocking and adding.

void HardwareKeyTest::addsAndUnlocks_data()
{
    QTest::addColumn<QString>("file");
    QTest::addColumn<QString>("password");
    QTest::addColumn<QString>("keyFile");
    QTest::newRow("password") << "kdbx4-hardware-key.kdbx" << Password << "";
    QTest::newRow("password and key file")
        << "kdbx4-hardware-key-keyfile.kdbx" << Password << Fixtures + "fixture.keyx";
    QTest::newRow("key alone") << "kdbx4-hardware-key-only.kdbx" << "" << "";
}

void HardwareKeyTest::addsAndUnlocks()
{
    QFETCH(QString, file);
    QFETCH(QString, password);
    QFETCH(QString, keyFile);
    add(Fixtures + file, password, keyFile);
    QCOMPARE(Databases::hardwareKeySlot(Name), Slot);
    QCOMPARE(localFile(), readFile(Fixtures + file));
    QCOMPARE(m_nfc->contacts, 1);
    addEntry(QStringLiteral("Phone"));
    QCOMPARE(m_nfc->contacts, 2);

    restart();
    m_vault->unlock(password);
    QCOMPARE(m_vault->state(), Vault::Unlocking);
    QCOMPARE(m_vault->keyState(), Vault::KeyWaiting);
    m_nfc->hold(fixtureKey());
    waitUntilDecided();
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    QCOMPARE(m_vault->keyState(), Vault::KeyIdle);
    QVERIFY(titlesOf(*m_vault).contains(QStringLiteral("Phone")));
    QCOMPARE(m_nfc->contacts, 3);
}

void HardwareKeyTest::theOtherSlotOpensTheDatabase()
{
    FakeKey key;
    key.secrets.insert(1, fixtureKey().secrets.value(Slot));
    m_nfc->hold(key);
    m_vault->setSourcePath(KeyFixture);
    m_vault->addDatabase(Name, Password, Vault::KdfStandard, 1);
    waitUntilDecided();
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    QCOMPARE(Databases::hardwareKeySlot(Name), 1);
}

void HardwareKeyTest::failedUnlocks_data()
{
    QTest::addColumn<QString>("kind");
    QTest::addColumn<int>("expected");
    QTest::newRow("no service") << "no service" << int(Vault::NfcUnavailable);
    QTest::newRow("switched off") << "switched off" << int(Vault::NfcOff);
    QTest::newRow("no key") << "no key" << int(Vault::KeyNotFound);
    QTest::newRow("other card") << "other card" << int(Vault::NotAKey);
    QTest::newRow("empty slot") << "empty slot" << int(Vault::SlotEmpty);
    QTest::newRow("other key") << "other key" << int(Vault::WrongCredentials);
    QTest::newRow("wrong password") << "wrong password" << int(Vault::WrongCredentials);
    QTest::newRow("missing file") << "missing file" << int(Vault::FileUnreadable);
}

void HardwareKeyTest::failedUnlocks()
{
    QFETCH(QString, kind);
    QFETCH(int, expected);
    add();
    m_vault->lock();
    FakeKey held = fixtureKey();
    QString password = Password;
    const QString path = Databases::databasePath(Name);
    const QByteArray stored = localFile();
    if (kind == QLatin1String("no service"))
        m_nfc.reset();
    else if (kind == QLatin1String("switched off"))
        m_nfc->enabled = false;
    else if (kind == QLatin1String("other card"))
        held.selectable = false;
    else if (kind == QLatin1String("empty slot"))
        held.secrets.clear();
    else if (kind == QLatin1String("other key"))
        held = otherKey();
    else if (kind == QLatin1String("wrong password"))
        password = QStringLiteral("wrong");
    else if (kind == QLatin1String("missing file"))
        QVERIFY(QFile::rename(path, path + QStringLiteral("-aside")));

    if (kind == QLatin1String("missing file")) {
        // The page checks that it exists, so it vanishes only now.
        QVERIFY(QFile::copy(path + QStringLiteral("-aside"), path));
        m_vault->unlock(password);
        QVERIFY(QFile::remove(path));
        m_nfc->hold(held);
        waitUntilDecided();
        // The file may have been read just before.
        QVERIFY(m_vault->state() == Vault::Unlocked
                || m_vault->error() == Vault::FileUnreadable);
        return;
    }
    m_vault->unlock(password);
    if (m_nfc && kind != QLatin1String("no key"))
        m_nfc->hold(held);
    const bool retryable = expected != Vault::WrongCredentials;
    if (retryable) {
        QTRY_COMPARE_WITH_TIMEOUT(int(m_vault->keyProblem()), expected, TimeoutMs);
        QCOMPARE(m_vault->state(), Vault::Unlocking);
        QCOMPARE(m_vault->keyState(), Vault::KeyIdle);
        QCOMPARE(m_vault->error(), Vault::NoError);
    } else {
        waitUntilDecided();
        QCOMPARE(m_vault->state(), Vault::Locked);
        QCOMPARE(int(m_vault->error()), expected);
    }
    QCOMPARE(localFile(), stored);

    if (!m_nfc) {
        m_nfc.reset(new FakeNfc);
        QVERIFY(m_nfc->start(m_bus.connect(QStringLiteral("nfc-%1").arg(++m_connections))));
    }
    m_nfc->enabled = true;
    m_nfc->hold(fixtureKey());
    // A problem with the key does not cost the password.
    if (retryable)
        m_vault->waitForKey();
    else
        m_vault->unlock(Password);
    waitUntilDecided();
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    QCOMPARE(m_vault->keyProblem(), Vault::NoError);
}

void HardwareKeyTest::aPasswordWaitsThreeMinutesAtMost_data()
{
    QTest::addColumn<bool>("failed");
    QTest::newRow("while waiting") << false;
    QTest::newRow("after a failed try") << true;
}

void HardwareKeyTest::aPasswordWaitsThreeMinutesAtMost()
{
    QFETCH(bool, failed);
    restart(TimeoutMs);
    add();
    m_vault->lock();
    if (failed)
        m_nfc->hold(FakeKey());
    m_vault->unlock(Password);
    if (failed)
        QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyProblem(), Vault::SlotEmpty, TimeoutMs);
    bootTimeOffsetSeconds = 3 * MinuteSeconds - 20;
    QTest::qWait(5500);
    QCOMPARE(m_vault->state(), Vault::Unlocking);
    bootTimeOffsetSeconds = 3 * MinuteSeconds;
    // Without anything that asks for it.
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->state(), Vault::Locked, 6000);
    QCOMPARE(m_vault->error(), failed ? Vault::SlotEmpty : Vault::KeyNotFound);
    QCOMPARE(m_vault->keyState(), Vault::KeyIdle);
    QCOMPARE(m_vault->keyProblem(), Vault::NoError);
    m_nfc->hold(fixtureKey());
    m_vault->waitForKey();
    QCOMPARE(m_vault->keyState(), Vault::KeyIdle);
}

void HardwareKeyTest::anAnswerAfterThreeMinutesDoesNotUnlock()
{
    add();
    m_vault->lock();
    m_nfc->onChallenge = [](int) { bootTimeOffsetSeconds = 3 * MinuteSeconds; };
    m_nfc->hold(fixtureKey());
    m_vault->unlock(Password);
    waitUntilDecided();
    QCOMPARE(m_vault->state(), Vault::Locked);

    // The password of a file to merge has the same limit.
    m_nfc->onChallenge = nullptr;
    unlock();
    QSignalSpy failed(m_vault.data(), &Vault::mergeFailed);
    QVERIFY(m_vault->mergeFileWith(Fixtures + QStringLiteral("kdbx4-hardware-key.kdbx"), Password,
                                   QString(), false, Slot));
    QCOMPARE(m_vault->keyPrompt(), Vault::KeyToMergeFile);
    bootTimeOffsetSeconds = 6 * MinuteSeconds;
    m_vault->waitForKey();
    QCOMPARE(m_vault->keyPrompt(), Vault::NoKeyPrompt);
    QCOMPARE(failed.count(), 1);
}

void HardwareKeyTest::aSlipDoesNotCostThePassword()
{
    add();
    m_vault->lock();
    const int before = m_nfc->challenges.size();
    m_nfc->takeAwayAt = 2;
    m_vault->unlock(Password);
    m_nfc->hold(fixtureKey());
    QTRY_COMPARE(m_vault->keyProblem(), Vault::KeyRemoved);
    QCOMPARE(m_vault->state(), Vault::Unlocking);
    QCOMPARE(m_vault->keyState(), Vault::KeyWaiting);

    m_nfc->takeAwayAt = -1;
    m_nfc->hold(fixtureKey());
    waitUntilDecided();
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    // The second contact answered a new request from its beginning.
    QCOMPARE(m_nfc->challenges.size() - before, 2 + UnlockChallenges);
    QCOMPARE(m_nfc->challenges.mid(before + 2, 2), m_nfc->challenges.mid(before, 2));
}

void HardwareKeyTest::slipsDoNotGoOnForever()
{
    add();
    m_vault->lock();
    m_nfc->takeAwayAt = 0;
    const int before = m_nfc->contacts;
    m_vault->unlock(Password);
    connect(m_vault.data(), &Vault::keyStateChanged, m_nfc.data(), [this] {
        if (m_vault->keyState() == Vault::KeyWaiting)
            m_nfc->hold(fixtureKey());
    });
    m_nfc->hold(fixtureKey());
    QTRY_VERIFY_WITH_TIMEOUT(m_vault->keyState() == Vault::KeyIdle, TimeoutMs);
    QCOMPARE(m_vault->keyProblem(), Vault::KeyRemoved);
    QCOMPARE(m_vault->state(), Vault::Unlocking);
    QCOMPARE(m_nfc->contacts - before, 5);
    m_vault->disconnect(m_nfc.data());
}

void HardwareKeyTest::aRefusedAddStoresNothing()
{
    m_nfc->hold(fixtureKey());
    m_vault->setSourcePath(KeyFixture);
    m_vault->addDatabase(Name, QStringLiteral("wrong"), Vault::KdfStandard, Slot);
    waitUntilDecided();
    QCOMPARE(m_vault->error(), Vault::WrongCredentials);
    QVERIFY(!Databases::exists(Name));
    QCOMPARE(Databases::hardwareKeySlot(Name), 0);
    QCOMPARE(m_vault->sourcePath(), KeyFixture);
}

void HardwareKeyTest::aKdbx3FileWithAKeyIsRefused()
{
    m_vault->setSourcePath(Fixtures + QStringLiteral("kdbx31-aeskdf.kdbx"));
    m_vault->addDatabase(Name, Password, Vault::KdfStandard, Slot);
    waitUntilDecided();
    QCOMPARE(m_vault->error(), Vault::Kdbx3HardwareKey);
    QCOMPARE(m_nfc->requestedParameters, 0);
}

void HardwareKeyTest::cancellingAnUnlock()
{
    add();
    m_vault->lock();
    m_vault->unlock(Password);
    QCOMPARE(m_vault->keyState(), Vault::KeyWaiting);
    QTRY_COMPARE(m_nfc->parametersHeld, 1);
    m_vault->cancelKey();
    QCOMPARE(m_vault->state(), Vault::Locked);
    QCOMPARE(m_vault->keyState(), Vault::KeyIdle);
    QCOMPARE(m_vault->error(), Vault::NoError);
    QTRY_VERIFY(everythingGivenBack());
    const int contacts = m_nfc->contacts;
    m_nfc->hold(fixtureKey());
    QTest::qWait(100);
    QCOMPARE(m_nfc->contacts, contacts);
    QCOMPARE(m_vault->state(), Vault::Locked);
}

void HardwareKeyTest::aLockEndsAnUnlock()
{
    add();
    m_vault->lock();
    // At once, while the request is still being made, and during the contact.
    m_vault->unlock(Password);
    m_vault->lock();
    QCOMPARE(m_vault->state(), Vault::Locked);
    m_nfc->onChallenge = [this](int index) {
        if (index == 2)
            m_vault->lock();
    };
    m_vault->unlock(Password);
    m_nfc->hold(fixtureKey());
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->state(), Vault::Locked, TimeoutMs);
    QTest::qWait(200);
    QCOMPARE(m_vault->state(), Vault::Locked);
    QCOMPARE(m_vault->keyState(), Vault::KeyIdle);
    QTRY_VERIFY(everythingGivenBack());
}

void HardwareKeyTest::closingEndsAnUnlock()
{
    add();
    m_vault->lock();
    m_vault->unlock(Password);
    QTRY_COMPARE(m_nfc->parametersHeld, 1);
    m_vault.reset();
    QTRY_VERIFY(everythingGivenBack());

    // And while the task that makes the request may still run.
    restart();
    m_vault->unlock(Password);
    m_vault.reset();
}

void HardwareKeyTest::leavingTheForegroundEndsAnUnlock()
{
    add();
    enablePin();
    m_vault->lock();
    m_vault->unlockWithPin(Pin);
    QTRY_COMPARE(m_nfc->parametersHeld, 1);
    emit qApp->applicationStateChanged(Qt::ApplicationActive);
    QCOMPARE(m_vault->state(), Vault::Unlocking);
    emit qApp->applicationStateChanged(Qt::ApplicationInactive);
    QCOMPARE(m_vault->state(), Vault::Locked);
    QCOMPARE(m_vault->error(), Vault::NoError);
    QVERIFY(m_vault->quickUnlockReady());
    QTRY_VERIFY(everythingGivenBack());

    // Once the key answered, the unlock goes on without NFC.
    m_vault->unlockWithPin(Pin);
    m_nfc->hold(fixtureKey());
    QTRY_VERIFY(m_vault->keyState() == Vault::KeyIdle);
    QCOMPARE(m_vault->state(), Vault::Unlocking);
    emit qApp->applicationStateChanged(Qt::ApplicationInactive);
    waitUntilDecided();
    QCOMPARE(m_vault->state(), Vault::Unlocked);
}

void HardwareKeyTest::changingTheSlot()
{
    add();
    QVERIFY(!m_vault->setHardwareKeySlot(Name, 1));
    m_vault->lock();
    QVERIFY(!m_vault->setHardwareKeySlot(Name, 3));
    QVERIFY(!m_vault->setHardwareKeySlot(QStringLiteral("Other"), 1));
    QVERIFY(m_vault->setHardwareKeySlot(Name, 1));
    m_nfc->hold(fixtureKey());
    m_vault->unlock(Password);
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyProblem(), Vault::SlotEmpty, TimeoutMs);
    m_vault->cancelKey();
    QCOMPARE(m_vault->state(), Vault::Locked);
    QVERIFY(m_vault->setHardwareKeySlot(Name, Slot));
    m_vault->unlock(Password);
    waitUntilDecided();
    QCOMPARE(m_vault->state(), Vault::Unlocked);
}

void HardwareKeyTest::deletingTheDatabaseForgetsItsSlot()
{
    add();
    m_vault->lock();
    QVERIFY(m_vault->removeDatabase(Name));
    QCOMPARE(Databases::hardwareKeySlot(Name), 0);

    // Also one that a version before this left behind.
    QVERIFY(Databases::setHardwareKeySlot(Name, 1));
    m_vault->createDatabase(Name, Password, Vault::KdfStandard);
    waitUntilDecided();
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    QCOMPARE(Databases::hardwareKeySlot(Name), 0);
}

void HardwareKeyTest::databasesWithoutAKeyNeedNoNfc()
{
    m_vault->createDatabase(Name, Password, Vault::KdfStandard);
    waitUntilDecided();
    QVERIFY(m_vault->addEntry(QString(), entry(QStringLiteral("Phone"))));
    QVERIFY(m_vault->saving());
    waitUntilIdle();
    QVERIFY(!m_vault->dirty());
    m_vault->waitForKey();
    QCOMPARE(m_vault->keyState(), Vault::KeyIdle);
    m_vault->cancelKey();
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    // A lock by hand waits for a running save and asks nothing.
    QVERIFY(m_vault->addEntry(QString(), entry(QStringLiteral("Later"))));
    m_vault->requestLock();
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->state(), Vault::Locked, TimeoutMs);
    QCOMPARE(m_vault->error(), Vault::NoError);
    m_vault->unlock(Password);
    waitUntilDecided();
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    QVERIFY(titlesOf(*m_vault).contains(QStringLiteral("Later")));
    QCOMPARE(m_nfc->requestedParameters, 0);
    QCOMPARE(m_nfc->contacts, 0);
}

// Saving and locking.

void HardwareKeyTest::everySaveAsksForTheKey()
{
    add();
    QSignalSpy saved(m_vault.data(), &Vault::saved);
    QSignalSpy failed(m_vault.data(), &Vault::saveFailed);
    const QStringList titles{QStringLiteral("First"), QStringLiteral("Second"),
                             QStringLiteral("Third")};
    for (int index = 0; index < titles.size(); ++index) {
        const QByteArray before = localFile();
        const int contacts = m_nfc->contacts;
        const int challenges = m_nfc->challenges.size();
        change(titles.at(index));
        QCOMPARE(m_vault->keyPrompt(), Vault::KeyToSave);
        QVERIFY(m_vault->busy());
        QCOMPARE(saved.count(), index);
        QCOMPARE(localFile(), before);
        answerPrompt();
        QVERIFY(!m_vault->dirty());
        QCOMPARE(saved.count(), index + 1);
        QVERIFY(localFile() != before);
        QCOMPARE(m_nfc->contacts, contacts + 1);
        QCOMPARE(m_nfc->challenges.size(), challenges + SaveChallenges);
    }
    QCOMPARE(failed.count(), 0);
    const QStringList stored = titlesIn(localFile());
    for (const QString &title : titles)
        QVERIFY(stored.contains(title));
}

void HardwareKeyTest::puttingTheSaveOffCollectsChanges()
{
    add();
    const QByteArray before = localFile();
    QSignalSpy failed(m_vault.data(), &Vault::saveFailed);
    change(QStringLiteral("First"));
    m_vault->waitForKey();
    m_vault->cancelKey();
    QCOMPARE(m_vault->keyPrompt(), Vault::NoKeyPrompt);
    QCOMPARE(m_vault->keyState(), Vault::KeyIdle);
    QCOMPARE(failed.count(), 1);
    QCOMPARE(m_vault->error(), Vault::KeyNeeded);
    QVERIFY(m_vault->dirty());
    QVERIFY(m_vault->savePutOff());
    QVERIFY(!m_vault->busy());
    QVERIFY(titlesOf(*m_vault).contains(QStringLiteral("First")));

    // Further changes do not ask, whatever kind they are.
    change(QStringLiteral("Second"));
    QCOMPARE(m_vault->keyPrompt(), Vault::NoKeyPrompt);
    QVERIFY(m_vault->setPin(Pin, 6, Password));
    waitUntilIdle();
    QCOMPARE(m_vault->quickUnlockHours(), 6);
    QCOMPARE(m_vault->keyPrompt(), Vault::NoKeyPrompt);
    QCOMPARE(localFile(), before);

    // One contact saves them all, and the next change asks again.
    m_vault->save();
    QCOMPARE(m_vault->keyPrompt(), Vault::KeyToSave);
    const int contacts = m_nfc->contacts;
    answerPrompt();
    QCOMPARE(m_nfc->contacts, contacts + 1);
    QVERIFY(!m_vault->dirty());
    QVERIFY(!m_vault->savePutOff());
    const QStringList titles = titlesIn(localFile());
    QVERIFY(titles.contains(QStringLiteral("First")));
    QVERIFY(titles.contains(QStringLiteral("Second")));
    change(QStringLiteral("Third"));
    QCOMPARE(m_vault->keyPrompt(), Vault::KeyToSave);
}

void HardwareKeyTest::aFailedWriteIsTriedAgainOnRequest()
{
    add();
    const QByteArray before = localFile();
    // A file in place of the backup directory keeps saves from working.
    const QString backups = Databases::backupDirectory();
    QVERIFY(writeFile(backups, "x"));
    QSignalSpy failed(m_vault.data(), &Vault::saveFailed);
    change(QStringLiteral("First"));
    answerPrompt();
    QCOMPARE(failed.count(), 1);
    QCOMPARE(m_vault->error(), Vault::FileUnwritable);
    QVERIFY(m_vault->dirty());
    QCOMPARE(localFile(), before);
    change(QStringLiteral("Second"));
    QCOMPARE(m_vault->keyPrompt(), Vault::NoKeyPrompt);

    QVERIFY(QFile::remove(backups));
    m_vault->save();
    answerPrompt();
    QVERIFY(!m_vault->dirty());
    QCOMPARE(titlesIn(localFile()).size(), titlesIn(before).size() + 2);
}

void HardwareKeyTest::aLockByHandOffersToSave_data()
{
    QTest::addColumn<bool>("prompted");
    QTest::addColumn<QString>("decision");
    for (const bool prompted : {true, false}) {
        for (const char *decision : {"save", "discard", "keep open"})
            QTest::newRow(qPrintable(QStringLiteral("%1, %2").arg(
                prompted ? QStringLiteral("during the prompt") : QStringLiteral("later"),
                QLatin1String(decision))))
                << prompted << QString::fromLatin1(decision);
    }
}

void HardwareKeyTest::aLockByHandOffersToSave()
{
    QFETCH(bool, prompted);
    QFETCH(QString, decision);
    add();
    const QByteArray before = localFile();
    change(QStringLiteral("Phone"));
    m_vault->waitForKey();
    if (!prompted)
        m_vault->cancelKey();
    m_vault->requestLock();
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    QCOMPARE(m_vault->keyPrompt(), Vault::KeyToLock);
    QVERIFY(m_vault->dirty());
    // Asking twice changes nothing.
    m_vault->requestLock();
    QCOMPARE(m_vault->keyPrompt(), Vault::KeyToLock);

    if (decision == QLatin1String("save")) {
        const int contacts = m_nfc->contacts;
        m_vault->waitForKey();
        m_nfc->hold(fixtureKey());
        QTRY_COMPARE_WITH_TIMEOUT(m_vault->state(), Vault::Locked, TimeoutMs);
        QCOMPARE(m_vault->error(), Vault::NoError);
        QCOMPARE(m_nfc->contacts, contacts + 1);
        QVERIFY(titlesIn(localFile()).contains(QStringLiteral("Phone")));
    } else if (decision == QLatin1String("discard")) {
        m_vault->discardAndLock();
        QCOMPARE(m_vault->state(), Vault::Locked);
        // The user chose it, so nothing is reported, also not later.
        QCOMPARE(m_vault->error(), Vault::NoError);
        QCOMPARE(m_vault->keyPrompt(), Vault::NoKeyPrompt);
        QVERIFY(!m_vault->quickUnlockReady());
        restart();
        QCOMPARE(m_vault->error(), Vault::NoError);
        QCOMPARE(localFile(), before);
    } else {
        m_vault->cancelKey();
        QCOMPARE(m_vault->state(), Vault::Unlocked);
        QCOMPARE(m_vault->keyPrompt(), Vault::NoKeyPrompt);
        QVERIFY(m_vault->dirty());
        change(QStringLiteral("Later"));
        QCOMPARE(m_vault->keyPrompt(), Vault::NoKeyPrompt);
        m_vault->requestLock();
        QCOMPARE(m_vault->keyPrompt(), Vault::KeyToLock);
    }
}

void HardwareKeyTest::aLockByHandAsksOnlyForUnsavedChanges()
{
    add();
    m_vault->requestLock();
    QCOMPARE(m_vault->state(), Vault::Locked);
    unlock();
    addEntry(QStringLiteral("Phone"));
    m_vault->requestLock();
    QCOMPARE(m_vault->state(), Vault::Locked);
    QCOMPARE(m_vault->error(), Vault::NoError);

    // Also while an unlock waits for the key.
    m_vault->unlock(Password);
    m_vault->requestLock();
    QCOMPARE(m_vault->state(), Vault::Locked);
}

void HardwareKeyTest::aLockByHandDuringASaveWaitsForIt()
{
    add();
    int locks = 0;
    connect(m_vault.data(), &Vault::savingChanged, m_nfc.data(), [&] {
        if (!m_vault->saving())
            return;
        m_vault->requestLock();
        locks += m_vault->locking();
    });
    QSignalSpy prompts(m_vault.data(), &Vault::keyPromptChanged);
    change(QStringLiteral("Phone"));
    m_vault->waitForKey();
    m_nfc->hold(fixtureKey());
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->state(), Vault::Locked, TimeoutMs);
    QCOMPARE(m_vault->error(), Vault::NoError);
    QCOMPARE(prompts.count(), 2);
    QCOMPARE(locks, 1);

    // The save that does not work leaves the decision to the user.
    unlock();
    change(QStringLiteral("Lost"));
    m_vault->waitForKey();
    m_nfc->hold(otherKey());
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyPrompt(), Vault::KeyToLock, TimeoutMs);
    QCOMPARE(locks, 2);
    QCOMPARE(m_vault->keyProblem(), Vault::OtherKey);
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    QVERIFY(m_vault->dirty());
}

void HardwareKeyTest::aLockByHandDuringAMergePrompt_data()
{
    QTest::addColumn<bool>("changed");
    QTest::newRow("nothing to save") << false;
    QTest::newRow("a change that was put off") << true;
}

void HardwareKeyTest::aLockByHandDuringAMergePrompt()
{
    QFETCH(bool, changed);
    add();
    const QString path = m_directory->filePath(QStringLiteral("computer.kdbx"));
    QVERIFY(writeFile(path, withEntry(localFile(), QStringLiteral("Computer"))));
    if (changed) {
        change(QStringLiteral("Phone"));
        m_vault->cancelKey();
    }
    QSignalSpy failed(m_vault.data(), &Vault::mergeFailed);
    QVERIFY(m_vault->mergeFile(path));
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyPrompt(), Vault::KeyToMergeFile, TimeoutMs);
    m_vault->requestLock();
    QCOMPARE(failed.count(), 1);
    QVERIFY(!m_vault->locking());
    QCOMPARE(m_vault->state(), changed ? Vault::Unlocked : Vault::Locked);
    QCOMPARE(m_vault->keyPrompt(), changed ? Vault::KeyToLock : Vault::NoKeyPrompt);
}

void HardwareKeyTest::aLockByHandWhileAPinIsSetOffersToSave()
{
    add();
    QVERIFY(m_vault->setPin(Pin, 6, Password));
    m_vault->requestLock();
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyPrompt(), Vault::KeyToLock, TimeoutMs);
    m_vault->waitForKey();
    m_nfc->hold(fixtureKey());
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->state(), Vault::Locked, TimeoutMs);
    QCOMPARE(m_vault->error(), Vault::NoError);
    QVERIFY(m_vault->quickUnlockReady());
}

void HardwareKeyTest::anAutomaticLockDiscards_data()
{
    QTest::addColumn<QString>("when");
    QTest::newRow("during the prompt") << "prompt";
    QTest::newRow("while the user decides") << "decision";
    QTest::newRow("later") << "later";
}

void HardwareKeyTest::anAutomaticLockDiscards()
{
    QFETCH(QString, when);
    add();
    change(QStringLiteral("Phone"));
    if (when == QLatin1String("decision"))
        m_vault->requestLock();
    if (when == QLatin1String("later")) {
        m_vault->cancelKey();
    } else {
        m_vault->waitForKey();
        QTRY_COMPARE(m_nfc->parametersHeld, 1);
    }
    QSignalSpy locked(m_vault.data(), &Vault::lockedAutomatically);
    bootTimeOffsetSeconds = 60 * MinuteSeconds;
    m_vault->recycleBinId();
    QCOMPARE(m_vault->state(), Vault::Locked);
    QCOMPARE(m_vault->error(), Vault::ChangesDiscarded);
    QCOMPARE(locked.count(), 1);
    QCOMPARE(m_vault->keyPrompt(), Vault::NoKeyPrompt);
    QTRY_VERIFY(everythingGivenBack());
}

void HardwareKeyTest::quittingSaysWhatWasLost_data()
{
    QTest::addColumn<QString>("when");
    QTest::newRow("during the prompt") << "prompt";
    QTest::newRow("after the save was put off") << "put off";
    QTest::newRow("while a PIN is derived") << "pin";
    QTest::newRow("while a change waits") << "waiting";
}

// Both when the app closes and when it is killed.
void HardwareKeyTest::quittingSaysWhatWasLost()
{
    QFETCH(QString, when);
    add();
    addEntry(QStringLiteral("Saved"));
    for (const bool killed : {false, true}) {
        if (when == QLatin1String("pin")) {
            QVERIFY(m_vault->setPin(Pin, 6, Password));
        } else if (when == QLatin1String("waiting")) {
            QVERIFY(m_vault->startPasswordReport());
            QVERIFY(m_vault->addEntry(QString(), entry(QStringLiteral("Lost"))));
        } else {
            change(QStringLiteral("Lost"));
            if (when == QLatin1String("put off"))
                m_vault->cancelKey();
        }
        if (!killed)
            QVERIFY(QMetaObject::invokeMethod(qApp, "aboutToQuit", Qt::DirectConnection));
        // Until it was seen: another start shows it again.
        for (int starts = 0; starts < 2; ++starts) {
            restart();
            QCOMPARE(m_vault->error(), Vault::ChangesDiscarded);
        }
        unlock();
        QCOMPARE(m_vault->state(), Vault::Unlocked);
        QCOMPARE(m_vault->quickUnlockHours(), 0);
        QVERIFY(!titlesOf(*m_vault).contains(QStringLiteral("Lost")));
        m_vault->lock();
        restart();
        QCOMPARE(m_vault->error(), Vault::NoError);
        unlock();
    }
}

void HardwareKeyTest::anAutomaticLockIsReportedAfterARestart()
{
    add();
    change(QStringLiteral("Lost"));
    m_vault->cancelKey();
    bootTimeOffsetSeconds = 60 * MinuteSeconds;
    m_vault->recycleBinId();
    QCOMPARE(m_vault->error(), Vault::ChangesDiscarded);
    QVERIFY(QMetaObject::invokeMethod(qApp, "aboutToQuit", Qt::DirectConnection));
    restart();
    QCOMPARE(m_vault->error(), Vault::ChangesDiscarded);
    // A failed unlock does not count as seen by the owner.
    m_nfc->hold(fixtureKey());
    m_vault->unlock(QStringLiteral("typo"));
    waitUntilDecided();
    m_nfc->takeAway();
    QCOMPARE(m_vault->error(), Vault::WrongCredentials);
    restart();
    QCOMPARE(m_vault->error(), Vault::ChangesDiscarded);
}

void HardwareKeyTest::lostChangesBelongToTheirDatabase()
{
    const QString other = QStringLiteral("Other");
    create(other);
    m_vault->lock();
    add();
    change(QStringLiteral("Lost"));
    m_vault->cancelKey();
    restart();
    QCOMPARE(m_vault->error(), Vault::ChangesDiscarded);

    m_vault->setDatabaseName(other);
    QCOMPARE(m_vault->error(), Vault::NoError);
    m_vault->unlock(Password);
    waitUntilDecided();
    m_vault->lock();
    QCOMPARE(m_vault->error(), Vault::NoError);
    m_vault->setDatabaseName(Name);
    QCOMPARE(m_vault->error(), Vault::ChangesDiscarded);
    // Not on the page that adds a file.
    m_vault->setSourcePath(KeyFixture);
    QCOMPARE(m_vault->error(), Vault::NoError);
    m_vault->setSourcePath(QString());
    QCOMPARE(m_vault->error(), Vault::ChangesDiscarded);

    // A new database of that name lost nothing.
    QVERIFY(m_vault->removeDatabase(Name));
    QVERIFY(!Databases::hasUnsavedChanges(Name));
    QVERIFY(Databases::setUnsavedChanges(Name, true));
    create();
    QVERIFY(!Databases::hasUnsavedChanges(Name));
}

void HardwareKeyTest::savedChangesAreNotReportedAsLost()
{
    add();
    change(QStringLiteral("Phone"));
    m_vault->cancelKey();
    m_vault->save();
    answerPrompt();
    QVERIFY(!m_vault->dirty());
    restart();
    QCOMPARE(m_vault->error(), Vault::NoError);

    // The app closes while the save runs, which still finishes.
    unlock();
    change(QStringLiteral("Last"));
    m_vault->waitForKey();
    QSignalSpy saving(m_vault.data(), &Vault::savingChanged);
    m_nfc->hold(fixtureKey());
    while (saving.isEmpty())
        QVERIFY(saving.wait(TimeoutMs));
    QVERIFY(m_vault->saving());
    QVERIFY(QMetaObject::invokeMethod(qApp, "aboutToQuit", Qt::DirectConnection));
    restart();
    m_nfc->takeAway();
    QCOMPARE(m_vault->error(), Vault::NoError);
    unlock();
    QVERIFY(titlesOf(*m_vault).contains(QStringLiteral("Last")));

    // A change that changed nothing, after it waited.
    QSignalSpy finished(m_vault.data(), &Vault::passwordReportFinished);
    QVERIFY(m_vault->startPasswordReport());
    QVERIFY(m_vault->emptyRecycleBin());
    QVERIFY(finished.wait(TimeoutMs));
    if (m_vault->keyPrompt() != Vault::NoKeyPrompt)
        answerPrompt();
    QVERIFY(m_vault->startPasswordReport());
    QVERIFY(m_vault->emptyRecycleBin());
    waitUntilIdle();
    QVERIFY(!m_vault->dirty());
    QVERIFY(!Databases::hasUnsavedChanges(Name));
}

void HardwareKeyTest::aFailedSaveIsReportedAfterTheAppWasKilled()
{
    create();
    const QString directory = QFileInfo(Databases::databasePath(Name)).path();
    QVERIFY(QFile::setPermissions(directory, QFile::ReadOwner | QFile::ExeOwner));
    QVERIFY(m_vault->addEntry(QString(), entry(QStringLiteral("Lost"))));
    waitUntilIdle();
    QVERIFY(m_vault->dirty());
    restart();
    QVERIFY(QFile::setPermissions(directory,
                                  QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    QCOMPARE(m_vault->error(), Vault::ChangesDiscarded);
}

void HardwareKeyTest::aSaveCutOffWithoutAKeyIsReported()
{
    create();
    waitUntilIdle();
    QVERIFY(!Databases::hasUnsavedChanges(Name));
    QVERIFY(m_vault->addEntry(QString(), entry(QStringLiteral("Cut off"))));
    QVERIFY(m_vault->saving());
    // What a killed app leaves behind: the settings as they are on disk now.
    const QByteArray duringSave = readFile(Databases::settingsPath());
    waitUntilIdle();
    QVERIFY(!m_vault->dirty());
    QVERIFY(!Databases::hasUnsavedChanges(Name));
    restart();
    QCOMPARE(m_vault->error(), Vault::NoError);

    m_vault.reset();
    QVERIFY(writeFile(Databases::settingsPath(), duringSave));
    restart();
    QCOMPARE(m_vault->error(), Vault::ChangesDiscarded);
    unlock();
    m_vault->lock();
    restart();
    QCOMPARE(m_vault->error(), Vault::NoError);
}

void HardwareKeyTest::changesOfTheAppItselfWaitQuietly()
{
    add();
    enablePin();
    setUpSync();
    m_vault->lock();
    // Another phone's secret: the settings do not count here.
    QVERIFY(writeFile(Databases::deviceSecretPath(), QByteArray(SV_DEVICE_SECRET_LENGTH, 'x')));
    const QByteArray before = localFile();
    const auto openAndClose = [&] {
        QSignalSpy prompts(m_vault.data(), &Vault::keyPromptChanged);
        unlock();
        QCOMPARE(m_vault->state(), Vault::Unlocked);
        QCOMPARE(m_vault->quickUnlockHours(), 0);
        QVERIFY(!m_vault->dirty());
        QVERIFY(!m_vault->busy());
        QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Idle, TimeoutMs);
        // Longer than the delay of a sync after a save.
        QTest::qWait(2500);
        QCOMPARE(prompts.count(), 0);
        QCOMPARE(m_sync->state(), Sync::Idle);
        QCOMPARE(localFile(), before);
        QCOMPARE(fakeNextcloud.uploads.size(), 1);
    };
    openAndClose();
    m_vault->requestLock();
    QCOMPARE(m_vault->state(), Vault::Locked);
    QCOMPARE(m_vault->error(), Vault::NoError);

    // Redone at the next unlock, and written with the next change.
    openAndClose();
    addEntry(QStringLiteral("Phone"));
    m_vault->lock();
    bool loading = true;
    connect(m_vault.data(), &Vault::stateChanged, m_nfc.data(), [&] {
        if (m_vault->state() == Vault::Unlocked)
            loading = m_vault->loadingQuickUnlock();
    });
    unlock();
    QVERIFY(!loading);
}

void HardwareKeyTest::anotherKeyDoesNotSave()
{
    add();
    const QByteArray before = localFile();
    QSignalSpy failed(m_vault.data(), &Vault::saveFailed);
    change(QStringLiteral("Phone"));
    m_vault->waitForKey();
    m_nfc->hold(otherKey());
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyProblem(), Vault::OtherKey, TimeoutMs);
    waitUntilSaved();
    QCOMPARE(m_vault->keyPrompt(), Vault::KeyToSave);
    QCOMPARE(m_vault->keyState(), Vault::KeyIdle);
    QCOMPARE(failed.count(), 0);
    QVERIFY(m_vault->dirty());
    QCOMPARE(localFile(), before);
    m_nfc->takeAway();
    answerPrompt();
    QCOMPARE(m_vault->keyProblem(), Vault::NoError);
    QVERIFY(!m_vault->dirty());
}

void HardwareKeyTest::unequalAnswersDoNotSave()
{
    add();
    const QByteArray before = localFile();
    change(QStringLiteral("Phone"));
    m_nfc->onAnswer = [](int index, const QByteArray &, QByteArray &answer) {
        if (index == 2)
            answer[0] = static_cast<char>(answer.at(0) ^ 1);
    };
    m_vault->waitForKey();
    m_nfc->hold(fixtureKey());
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyProblem(), Vault::OtherKey, TimeoutMs);
    waitUntilSaved();
    QCOMPARE(localFile(), before);
    m_nfc->onAnswer = nullptr;
    answerPrompt();
    QVERIFY(!m_vault->dirty());
}

void HardwareKeyTest::aFailedContactKeepsThePrompt()
{
    add();
    change(QStringLiteral("Phone"));
    m_vault->waitForKey();
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyProblem(), Vault::KeyNotFound, TimeoutMs);
    QCOMPARE(m_vault->keyPrompt(), Vault::KeyToSave);
    QVERIFY(m_vault->dirty());
    answerPrompt();
    QVERIFY(!m_vault->dirty());
}

void HardwareKeyTest::nfcIsUsedOnlyWhileThePromptIsShown()
{
    add();
    const int requested = m_nfc->requestedParameters;
    const int contacts = m_nfc->contacts;
    change(QStringLiteral("Phone"));
    m_nfc->hold(fixtureKey());
    QTest::qWait(100);
    QCOMPARE(m_nfc->requestedParameters, requested);
    m_nfc->takeAway();
    m_vault->waitForKey();
    QTRY_COMPARE(m_nfc->parametersHeld, 1);
    m_vault->pauseWaitingForKey();
    QTRY_COMPARE(m_nfc->parametersHeld, 0);
    QCOMPARE(m_vault->keyPrompt(), Vault::KeyToSave);
    m_nfc->hold(fixtureKey());
    QTest::qWait(100);
    QCOMPARE(m_nfc->contacts, contacts);
    m_nfc->takeAway();
    answerPrompt();
    QVERIFY(!m_vault->dirty());
}

void HardwareKeyTest::changesDuringAPromptAreMadeAfterwards()
{
    add();
    change(QStringLiteral("First"));
    QVERIFY(m_vault->addEntry(QString(), entry(QStringLiteral("Second"))));
    QVERIFY(!m_vault->startPasswordReport());
    QVERIFY(!m_vault->setPin(Pin, 6, Password));
    QVERIFY(!m_vault->mergeFile(KeyFixture));
    QVERIFY(!m_vault->merging());
    m_vault->save();
    QVERIFY(!m_vault->saving());
    QSignalSpy saved(m_vault.data(), &Vault::saved);
    m_vault->waitForKey();
    m_nfc->hold(fixtureKey());
    QTRY_COMPARE_WITH_TIMEOUT(saved.count(), 1, TimeoutMs);
    m_nfc->takeAway();
    waitUntilSaved();
    // The second change needs the next contact.
    QCOMPARE(m_vault->keyPrompt(), Vault::KeyToSave);
    QVERIFY(m_vault->dirty());
    QVERIFY(m_vault->addEntry(QString(), entry(QStringLiteral("Third"))));
    m_vault->cancelKey();
    QCOMPARE(m_vault->keyPrompt(), Vault::NoKeyPrompt);
    const QStringList titles = titlesOf(*m_vault);
    for (const char *title : {"First", "Second", "Third"})
        QVERIFY(titles.contains(QLatin1String(title)));
}

void HardwareKeyTest::aPassedDeadlineWinsOverAWaitingChange()
{
    create();
    QSignalSpy failed(m_vault.data(), &Vault::changeFailed);
    QSignalSpy saved(m_vault.data(), &Vault::saved);
    QVERIFY(m_vault->addEntry(QString(), entry(QStringLiteral("First"))));
    QVERIFY(m_vault->saving());
    QVERIFY(m_vault->addEntry(QString(), entry(QStringLiteral("Second"))));
    bootTimeOffsetSeconds = 60 * MinuteSeconds;
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->state(), Vault::Locked, TimeoutMs);
    QCOMPARE(m_vault->error(), Vault::ChangesDiscarded);
    QCOMPARE(saved.count(), 1);
    QCOMPARE(failed.count(), 0);
    bootTimeOffsetSeconds = 0;
    m_vault->unlock(Password);
    waitUntilDecided();
    QCOMPARE(titlesOf(*m_vault), QStringList(QStringLiteral("First")));
}

void HardwareKeyTest::waitingChangesKeepTheirOrder()
{
    create();
    addEntryWithoutKey(QStringLiteral("Entry"));
    QVERIFY(m_vault->setPin(Pin, 6, Password));
    waitUntilIdle();
    QSignalSpy finished(m_vault.data(), &Vault::passwordReportFinished);
    QVERIFY(m_vault->startPasswordReport());
    QVERIFY(finished.wait(TimeoutMs));
    const QString id = finished.first().first().toList().first().toMap()
                           .value(QStringLiteral("id")).toString();
    m_vault->lock();

    // The settings of the PIN still load when the report is done.
    m_vault->unlock(Password);
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->state(), Vault::Unlocked, TimeoutMs);
    QVERIFY(m_vault->loadingQuickUnlock());
    QVERIFY(m_vault->startPasswordReport());
    QVERIFY(m_vault->updateEntry(id, entry(QStringLiteral("First edit"))));
    waitUntilIdle();
    QVERIFY(m_vault->updateEntry(id, entry(QStringLiteral("Second edit"))));
    QTRY_VERIFY_WITH_TIMEOUT(!m_vault->loadingQuickUnlock() && !m_vault->busy(), TimeoutMs);
    QVERIFY(!m_vault->dirty());
    QCOMPARE(m_vault->fieldValue(id, QStringLiteral("Title")), QStringLiteral("Second edit"));
    QCOMPARE(m_vault->historyLength(id), 2);
}

void HardwareKeyTest::closingDuringAPrompt()
{
    add();
    const QByteArray before = localFile();
    change(QStringLiteral("Phone"));
    m_vault->waitForKey();
    QTRY_COMPARE(m_nfc->parametersHeld, 1);
    m_vault.reset();
    QTRY_VERIFY(everythingGivenBack());
    QCOMPARE(localFile(), before);
}

void HardwareKeyTest::anImportWaitsForTheKey_data()
{
    QTest::addColumn<QString>("kind");
    QTest::newRow("key held") << "held";
    QTest::newRow("put off") << "put off";
    QTest::newRow("after an earlier change was put off") << "earlier";
    QTest::newRow("while the vault is busy") << "busy";
}

void HardwareKeyTest::anImportWaitsForTheKey()
{
    QFETCH(QString, kind);
    const QString path = m_directory->filePath(QStringLiteral("export.json"));
    QVERIFY(writeFile(path, "{\"encrypted\":false,\"folders\":[],\"items\":[{\"id\":"
                            "\"11111111-1111-4111-8111-111111111111\",\"type\":1,\"name\":"
                            "\"Imported\",\"login\":{\"username\":\"u\",\"password\":\"pin1\"}}]}"));
    add();
    Importer importer(m_vault.data());
    QSignalSpy finished(&importer, &Importer::finished);
    QSignalSpy failed(&importer, &Importer::failed);
    if (kind == QLatin1String("earlier")) {
        change(QStringLiteral("Phone"));
        m_vault->cancelKey();
    }
    importer.inspect(path);
    QTRY_COMPARE(importer.kind(), Importer::Unencrypted);
    importer.start(QString());
    if (kind == QLatin1String("busy"))
        QVERIFY(m_vault->startPasswordReport());
    if (kind != QLatin1String("earlier")) {
        QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyPrompt(), Vault::KeyToSave, TimeoutMs);
        QTest::qWait(50);
        QCOMPARE(finished.count(), 0);
        QCOMPARE(failed.count(), 0);
        if (kind == QLatin1String("put off"))
            m_vault->cancelKey();
        else
            answerPrompt();
    }
    const bool saved = kind == QLatin1String("held") || kind == QLatin1String("busy");
    QTRY_COMPARE_WITH_TIMEOUT(finished.count() + failed.count(), 1, TimeoutMs);
    QCOMPARE(finished.count(), saved ? 1 : 0);
    if (saved) {
        QVERIFY(titlesIn(localFile()).contains(QStringLiteral("Imported")));
        QVERIFY(finished.first().at(2).toBool());
    } else {
        QCOMPARE(failed.first().first().toInt(), int(Importer::NotSaved));
        QVERIFY(m_vault->dirty());
        QVERIFY(!importer.removeImportedFile());
        QVERIFY(titlesOf(*m_vault).contains(QStringLiteral("Imported")));
    }
}

// The version that was opened last.

void HardwareKeyTest::aWrongAnswerCostsNoVersionThatOpened_data()
{
    QTest::addColumn<bool>("restarted");
    QTest::newRow("same session") << false;
    QTest::newRow("after a restart") << true;
}

void HardwareKeyTest::aWrongAnswerCostsNoVersionThatOpened()
{
    QFETCH(bool, restarted);
    add();
    addEntry(QStringLiteral("Good"));
    m_vault->lock();
    unlock();
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    const QByteArray good = localFile();

    // The key answers both challenges for a save alike, but wrongly.
    m_nfc->onAnswer = [](int index, const QByteArray &, QByteArray &answer) {
        if (index == 1 || index == 2)
            answer[0] = static_cast<char>(answer.at(0) ^ 1);
    };
    for (int saves = 0; saves < 10; ++saves)
        addEntry(QStringLiteral("Unreadable"));
    m_nfc->onAnswer = nullptr;
    const QByteArray unreadable = localFile();
    QCOMPARE(openedVersion(), good);
    QCOMPARE(rotation().size(), 3);

    if (restarted)
        restart();
    else
        m_vault->requestLock();
    QCOMPARE(m_vault->state(), Vault::Locked);
    unlock();
    QCOMPARE(m_vault->state(), Vault::Locked);
    QCOMPARE(m_vault->error(), Vault::WrongCredentials);
    QCOMPARE(openedVersion(), good);

    QVERIFY(Databases::hasOpenedVersion(Name));
    QVERIFY(m_vault->restoreOpenedVersion(Name));
    QCOMPARE(m_vault->error(), Vault::NoError);
    QCOMPARE(localFile(), good);
    QCOMPARE(openedVersion(), good);
    QVERIFY(!Databases::hasOpenedVersion(Name));
    QVERIFY(!m_vault->restoreOpenedVersion(Name));
    QCOMPARE(rotation().size(), 3);
    QCOMPARE(replacedVersion(), unreadable);

    unlock();
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    QVERIFY(titlesOf(*m_vault).contains(QStringLiteral("Good")));
    QVERIFY(!m_vault->restoreOpenedVersion(Name));
    addEntry(QStringLiteral("Better"));
    QCOMPARE(openedVersion(), good);
    const QByteArray better = localFile();
    m_vault->lock();
    unlock();
    addEntry(QStringLiteral("Best"));
    QCOMPARE(openedVersion(), better);
    QCOMPARE(rotation().size(), 3);
}

void HardwareKeyTest::aPinUnlockProvesTheFileToo()
{
    add();
    enablePin();
    const QByteArray opened = localFile();
    m_vault->lock();
    m_vault->unlockWithPin(Pin);
    m_nfc->hold(fixtureKey());
    waitUntilDecided();
    m_nfc->takeAway();
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    addEntry(QStringLiteral("Phone"));
    QCOMPARE(openedVersion(), opened);
}

void HardwareKeyTest::databasesWithoutAKeyKeepItToo()
{
    const auto add = [this](const QString &title) {
        QVERIFY(m_vault->addEntry(QString(), entry(title)));
        waitUntilIdle();
        QVERIFY(!m_vault->dirty());
    };
    const auto reopen = [this] {
        m_vault->lock();
        m_vault->unlock(Password);
        waitUntilDecided();
        QCOMPARE(m_vault->state(), Vault::Unlocked);
    };
    m_vault->createDatabase(Name, Password, Vault::KdfStandard);
    waitUntilDecided();
    // Written, but never opened.
    add(QStringLiteral("One"));
    QCOMPARE(openedVersion(), QByteArray());
    QCOMPARE(rotation().size(), 1);

    reopen();
    const QByteArray first = localFile();
    // A write that fails after the backup keeps it, and so does the next try.
    const QString directory = QFileInfo(Databases::databasePath(Name)).path();
    QVERIFY(QFile::setPermissions(directory, QFile::ReadOwner | QFile::ExeOwner));
    QVERIFY(m_vault->addEntry(QString(), entry(QStringLiteral("Two"))));
    waitUntilIdle();
    QVERIFY(m_vault->dirty());
    QVERIFY(QFile::setPermissions(directory,
                                  QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    QCOMPARE(localFile(), first);
    QCOMPARE(openedVersion(), first);
    QVERIFY(!Databases::hasOpenedVersion(Name));
    for (int saves = 0; saves < 5; ++saves) {
        add(QStringLiteral("More"));
        QCOMPARE(openedVersion(), first);
    }
    QCOMPARE(rotation().size(), 3);
    QVERIFY(Databases::hasOpenedVersion(Name));

    reopen();
    const QByteArray second = localFile();
    QCOMPARE(openedVersion(), first);
    add(QStringLiteral("Last"));
    QCOMPARE(openedVersion(), second);
    QCOMPARE(m_nfc->requestedParameters, 0);
}

void HardwareKeyTest::shortSessionsFillTheRotation_data()
{
    QTest::addColumn<bool>("key");
    QTest::newRow("without a key") << false;
    QTest::newRow("with a key") << true;
}

void HardwareKeyTest::shortSessionsFillTheRotation()
{
    QFETCH(bool, key);
    if (key)
        add();
    else
        create();
    m_vault->lock();
    QList<QByteArray> versions;
    for (int session = 1; session <= 5; ++session) {
        unlock();
        QCOMPARE(m_vault->state(), Vault::Unlocked);
        versions.append(localFile());
        if (key)
            addEntry(QStringLiteral("Phone"));
        else
            addEntryWithoutKey(QStringLiteral("Phone"));
        m_vault->lock();
        QCOMPARE(openedVersion(), versions.last());
        QCOMPARE(rotation().size(), qMin(session, 3));
    }
    const QDir backups(Databases::backupDirectory());
    const QStringList files = rotation();
    for (int index = 0; index < 3; ++index)
        QCOMPARE(readFile(backups.filePath(files.at(index))), versions.at(index + 2));
}

void HardwareKeyTest::aMistakenRestoreCanBeUndone_data()
{
    QTest::addColumn<bool>("changed");
    QTest::newRow("at once") << false;
    QTest::newRow("after changes to the restored version") << true;
}

void HardwareKeyTest::aMistakenRestoreCanBeUndone()
{
    QFETCH(bool, changed);
    create();
    m_vault->lock();
    unlock();
    const QByteArray older = localFile();
    addEntryWithoutKey(QStringLiteral("Work"));
    const QByteArray newer = localFile();
    QVERIFY(!m_vault->restoreReplacedVersion(Name));
    m_vault->lock();
    QVERIFY(!Databases::hasReplacedVersion(Name));
    QVERIFY(!m_vault->restoreReplacedVersion(Name));

    const QStringList backups = rotation();
    QVERIFY(m_vault->restoreOpenedVersion(Name));
    QCOMPARE(localFile(), older);
    QCOMPARE(replacedVersion(), newer);
    QCOMPARE(rotation(), backups);
    QVERIFY(!Databases::hasOpenedVersion(Name));
    if (changed) {
        // More saves than the rotation holds do not cost the newer version.
        unlock();
        for (int saves = 0; saves < 5; ++saves)
            addEntryWithoutKey(QStringLiteral("After"));
        m_vault->lock();
        QCOMPARE(replacedVersion(), newer);
    }
    const QByteArray restored = localFile();
    restart();
    QVERIFY(Databases::hasReplacedVersion(Name));
    QVERIFY(m_vault->restoreReplacedVersion(Name));
    QCOMPARE(localFile(), newer);
    QCOMPARE(replacedVersion(), restored);
    QCOMPARE(openedVersion(), older);
    QVERIFY(Databases::hasOpenedVersion(Name));
    unlock();
    QCOMPARE(titlesOf(*m_vault), QStringList(QStringLiteral("Work")));
    m_vault->lock();

    // And back again.
    QVERIFY(m_vault->restoreReplacedVersion(Name));
    QCOMPARE(localFile(), restored);
    QCOMPARE(replacedVersion(), newer);

    QVERIFY(m_vault->removeDatabase(Name));
    QCOMPARE(QDir(Databases::backupDirectory()).entryList(QDir::Files), QStringList());
    QVERIFY(writeFile(Databases::backupDirectory() + QStringLiteral("/Test-replaced.kdbx"), newer));
    create();
    QCOMPARE(replacedVersion(), QByteArray());
}

void HardwareKeyTest::aFailedRestoreChangesNothing()
{
    create();
    m_vault->lock();
    unlock();
    addEntryWithoutKey(QStringLiteral("Work"));
    m_vault->lock();
    const QByteArray newer = localFile();
    const QByteArray older = openedVersion();
    const QString directory = QFileInfo(Databases::databasePath(Name)).path();
    QVERIFY(QFile::setPermissions(directory, QFile::ReadOwner | QFile::ExeOwner));
    QVERIFY(!m_vault->restoreOpenedVersion(Name));
    QVERIFY(QFile::setPermissions(directory,
                                  QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    QCOMPARE(localFile(), newer);
    QCOMPARE(openedVersion(), older);
    QVERIFY(Databases::hasOpenedVersion(Name));
    QVERIFY(!Databases::hasReplacedVersion(Name));
}

void HardwareKeyTest::aFailedSecondRestoreKeepsTheReplacedVersion()
{
    create();
    m_vault->lock();
    unlock();
    addEntryWithoutKey(QStringLiteral("Work"));
    m_vault->lock();
    const QByteArray best = localFile();
    QVERIFY(m_vault->restoreOpenedVersion(Name));
    unlock();
    addEntryWithoutKey(QStringLiteral("Later"));
    m_vault->lock();
    const QByteArray present = localFile();

    const QString directory = QFileInfo(Databases::databasePath(Name)).path();
    QVERIFY(QFile::setPermissions(directory, QFile::ReadOwner | QFile::ExeOwner));
    QVERIFY(!m_vault->restoreOpenedVersion(Name));
    QVERIFY(!m_vault->restoreReplacedVersion(Name));
    QVERIFY(QFile::setPermissions(directory,
                                  QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    QCOMPARE(localFile(), present);
    QCOMPARE(replacedVersion(), best);
}

void HardwareKeyTest::bringingBackKeepsTheRotation()
{
    create();
    m_vault->lock();
    unlock();
    for (int saves = 0; saves < 4; ++saves)
        addEntryWithoutKey(QStringLiteral("Work"));
    m_vault->lock();
    const QStringList backups = rotation();
    QCOMPARE(backups.size(), 3);
    QVERIFY(m_vault->restoreOpenedVersion(Name));
    for (int swaps = 0; swaps < 3; ++swaps)
        QVERIFY(m_vault->restoreReplacedVersion(Name));
    QCOMPARE(rotation(), backups);
}

void HardwareKeyTest::aRestoreCutOffLosesNoVersion()
{
    create();
    m_vault->lock();
    unlock();
    addEntryWithoutKey(QStringLiteral("Work"));
    m_vault->lock();
    const QString path = Databases::databasePath(Name);
    const QString replacing = QDir(Databases::backupDirectory())
                                  .filePath(Name + QStringLiteral(".sailvault-replacing"));
    const auto keepPresentFile = [&] {
        return ::link(QFile::encodeName(path).constData(),
                      QFile::encodeName(replacing).constData()) == 0;
    };
    const QByteArray present = localFile();
    const QByteArray opened = openedVersion();

    // Killed before the database file was replaced.
    QVERIFY(keepPresentFile());
    QVERIFY(!Databases::hasReplacedVersion(Name));
    QVERIFY(!QFile::exists(replacing));
    QCOMPARE(localFile(), present);

    // Killed right after it: the list offers the replaced file.
    const auto cutOff = [&] {
        const QString copy = path + QStringLiteral(".copy");
        return keepPresentFile() && writeFile(copy, opened)
            && ::rename(QFile::encodeName(copy).constData(),
                        QFile::encodeName(path).constData()) == 0;
    };
    QVERIFY(cutOff());
    QVERIFY(Databases::hasReplacedVersion(Name));
    QCOMPARE(replacedVersion(), present);
    QVERIFY(m_vault->restoreReplacedVersion(Name));
    QCOMPARE(localFile(), present);

    // Left as a second link to the version that is kept already.
    QVERIFY(m_vault->restoreOpenedVersion(Name));
    const QString replaced = QDir(Databases::backupDirectory())
                                 .filePath(Name + QStringLiteral("-replaced.kdbx"));
    QVERIFY(::link(QFile::encodeName(replaced).constData(),
                   QFile::encodeName(replacing).constData()) == 0);
    QVERIFY(m_vault->restoreReplacedVersion(Name));
    QVERIFY(!QFile::exists(replacing));
    QCOMPARE(localFile(), present);

    // A save before anyone looked at the list keeps it too.
    QVERIFY(cutOff());
    unlock();
    addEntryWithoutKey(QStringLiteral("Later"));
    m_vault->lock();
    QVERIFY(!QFile::exists(replacing));
    QCOMPARE(replacedVersion(), present);

    // Deleting the database leaves nothing of it.
    QVERIFY(keepPresentFile());
    QVERIFY(m_vault->removeDatabase(Name));
    QCOMPARE(QDir(Databases::backupDirectory()).entryList(QDir::Files), QStringList());
}

void HardwareKeyTest::aRestoreThatCannotKeepThePresentFileIsUndone()
{
    create();
    m_vault->lock();
    unlock();
    addEntryWithoutKey(QStringLiteral("Work"));
    m_vault->lock();
    const QByteArray present = localFile();
    const QString obstacle = QDir(Databases::backupDirectory())
                                 .filePath(Name + QStringLiteral("-replaced.kdbx"));
    QVERIFY(QDir().mkpath(obstacle));
    QVERIFY(!m_vault->restoreOpenedVersion(Name));
    QCOMPARE(localFile(), present);
    QVERIFY(QDir().rmdir(obstacle));
    QVERIFY(m_vault->restoreOpenedVersion(Name));
    QCOMPARE(replacedVersion(), present);
}

void HardwareKeyTest::addingUnderATakenNameChangesNothing()
{
    add();
    addEntry(QStringLiteral("Phone"));
    m_vault->lock();
    const QByteArray present = localFile();
    const QByteArray opened = openedVersion();
    const QStringList backups = QDir(Databases::backupDirectory()).entryList(QDir::Files);
    QVERIFY(Databases::setUnsavedChanges(Name, true));

    m_nfc->hold(fixtureKey());
    m_vault->setSourcePath(KeyFixture);
    m_vault->addDatabase(Name, Password, Vault::KdfStandard, Slot);
    waitUntilDecided();
    m_nfc->takeAway();
    QCOMPARE(m_vault->error(), Vault::FileExists);
    QCOMPARE(localFile(), present);
    QCOMPARE(openedVersion(), opened);
    QCOMPARE(QDir(Databases::backupDirectory()).entryList(QDir::Files), backups);
    QCOMPARE(Databases::hardwareKeySlot(Name), Slot);
    QVERIFY(Databases::hasUnsavedChanges(Name));
}

void HardwareKeyTest::failedWritesKeepTheRotation()
{
    create();
    for (int saves = 0; saves < 4; ++saves)
        addEntryWithoutKey(QStringLiteral("Work"));
    const QStringList before = rotation();
    const QString directory = QFileInfo(Databases::databasePath(Name)).path();
    QVERIFY(QFile::setPermissions(directory, QFile::ReadOwner | QFile::ExeOwner));
    QSignalSpy failed(m_vault.data(), &Vault::saveFailed);
    QVERIFY(m_vault->addEntry(QString(), entry("Unsaved")));
    QTRY_COMPARE_WITH_TIMEOUT(failed.count(), 1, 60000);
    for (int tries = 2; tries <= 4; ++tries) {
        m_vault->save();
        QTRY_COMPARE_WITH_TIMEOUT(failed.count(), tries, 60000);
    }
    QVERIFY(QFile::setPermissions(directory,
                                  QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    // The first try made one backup, the others none.
    QCOMPARE(rotation().mid(0, 2), before.mid(1));
}

void HardwareKeyTest::aFileChangedElsewhereKeepsItsOwnBackup()
{
    add();
    const QByteArray opened = localFile();
    const QByteArray other = withEntry(opened, QStringLiteral("Computer"));
    QVERIFY(writeFile(Databases::databasePath(Name), other));
    QSignalSpy replaced(m_vault.data(), &Vault::savedOverChangedFile);
    addEntry(QStringLiteral("Phone"));
    QCOMPARE(replaced.count(), 1);
    const QDir backups(Databases::backupDirectory());
    const QStringList files = backups.entryList(QDir::Files);
    QCOMPARE(files.size(), 1);
    QVERIFY(files.first().endsWith(QStringLiteral("-changed-elsewhere.kdbx")));
    QCOMPARE(readFile(backups.filePath(files.first())), other);
}

void HardwareKeyTest::aRewriteWithoutAKeyKeepsNoOriginal_data()
{
    QTest::addColumn<bool>("converted");
    QTest::newRow("KDBX 3.1") << true;
    QTest::newRow("settings of a PIN") << false;
}

void HardwareKeyTest::aRewriteWithoutAKeyKeepsNoOriginal()
{
    QFETCH(bool, converted);
    QString original = Fixtures + QStringLiteral("kdbx31-aeskdf.kdbx");
    if (!converted) {
        create();
        QVERIFY(m_vault->setPin(Pin, 6, Password));
        waitUntilIdle();
        original = m_directory->filePath(QStringLiteral("with-pin.kdbx"));
        QVERIFY(writeFile(original, localFile()));
        m_vault->lock();
        QVERIFY(m_vault->removeDatabase(Name));
    }
    m_vault->setSourcePath(original);
    m_vault->addDatabase(Name, Password, Vault::KdfStandard);
    waitUntilDecided();
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    const QByteArray stored = localFile();
    QVERIFY(stored != readFile(original));
    QCOMPARE(openedVersion(), QByteArray());
    addEntryWithoutKey(QStringLiteral("Phone"));
    QCOMPARE(openedVersion(), QByteArray());
    QCOMPARE(rotation().size(), 1);
    QCOMPARE(readFile(Databases::backupDirectory() + QLatin1Char('/') + rotation().first()),
             stored);
}

void HardwareKeyTest::aFailedAddLeavesNoVersion()
{
    add();
    enablePin();
    const QString path = m_directory->filePath(QStringLiteral("with-pin.kdbx"));
    QVERIFY(writeFile(path, localFile()));
    m_vault->lock();
    QVERIFY(m_vault->removeDatabase(Name));

    // Keeps the last step from working, as a full disk would.
    const QString obstacle = Databases::databasePath(Name) + QStringLiteral(".sailvault-tmp");
    QVERIFY(QDir().mkpath(obstacle));
    m_nfc->hold(fixtureKey());
    m_vault->setSourcePath(path);
    m_vault->addDatabase(Name, Password, Vault::KdfStandard, Slot);
    waitUntilDecided();
    m_nfc->takeAway();
    QCOMPARE(m_vault->error(), Vault::FileUnwritable);
    QVERIFY(!Databases::exists(Name));
    QCOMPARE(QDir(Databases::backupDirectory()).entryList(QDir::Files), QStringList());
    QCOMPARE(Databases::hardwareKeySlot(Name), 0);
    QVERIFY(QDir().rmdir(obstacle));
}

void HardwareKeyTest::anAddedFileThatIsRewrittenKeepsItsOriginal()
{
    add();
    enablePin();
    const QString path = m_directory->filePath(QStringLiteral("with-pin.kdbx"));
    const QByteArray withPin = localFile();
    QVERIFY(writeFile(path, withPin));
    m_vault->lock();
    QVERIFY(m_vault->removeDatabase(Name));

    const int contacts = m_nfc->contacts;
    const int challenges = m_nfc->challenges.size();
    add(path);
    QCOMPARE(m_nfc->contacts, contacts + 1);
    QCOMPARE(m_nfc->challenges.size(), challenges + SaveChallenges + 1);
    QCOMPARE(m_vault->quickUnlockHours(), 0);
    QVERIFY(localFile() != withPin);
    QCOMPARE(openedVersion(), withPin);
    addEntry(QStringLiteral("Phone"));
    QCOMPARE(openedVersion(), withPin);
    QCOMPARE(rotation().size(), 1);
}

void HardwareKeyTest::aRemovedDatabaseLeavesNoVersion()
{
    // A database with the name of a kept version is another one.
    const QString lookalike = Name + QStringLiteral("-opened");
    m_vault->createDatabase(lookalike, Password, Vault::KdfStandard);
    waitUntilDecided();
    m_vault->lock();
    add();
    addEntry(QStringLiteral("Phone"));
    m_vault->lock();
    const QByteArray opened = openedVersion();
    QVERIFY(!opened.isEmpty());
    QVERIFY(!Databases::hasOpenedVersion(lookalike));
    QVERIFY(m_vault->removeDatabase(lookalike));
    QCOMPARE(openedVersion(), opened);

    QVERIFY(m_vault->removeDatabase(Name));
    QCOMPARE(QDir(Databases::backupDirectory()).entryList(QDir::Files), QStringList());
    QVERIFY(!Databases::hasOpenedVersion(Name));
    add();
    QVERIFY(!Databases::hasOpenedVersion(Name));
    m_vault->lock();

    // Also when an earlier removal left it behind.
    QVERIFY(m_vault->removeDatabase(Name));
    QVERIFY(writeFile(Databases::backupDirectory() + QStringLiteral("/Test-opened.kdbx"), opened));
    add();
    QCOMPARE(openedVersion(), QByteArray());
}

void HardwareKeyTest::aRestoredVersionMergesWithTheServer_data()
{
    QTest::addColumn<bool>("readable");
    QTest::newRow("the copy on the server opens") << true;
    QTest::newRow("the copy on the server does not open") << false;
}

void HardwareKeyTest::aRestoredVersionMergesWithTheServer()
{
    QFETCH(bool, readable);
    add();
    setUpSync();
    m_vault->lock();
    unlock();
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Idle, TimeoutMs);
    const QByteArray opened = localFile();
    if (!readable) {
        m_nfc->onAnswer = [](int index, const QByteArray &, QByteArray &answer) {
            if (index == 1 || index == 2)
                answer[0] = static_cast<char>(answer.at(0) ^ 1);
        };
    }
    addEntry(QStringLiteral("Newer"));
    m_nfc->onAnswer = nullptr;
    QTRY_COMPARE_WITH_TIMEOUT(fakeNextcloud.uploads.size(), 2, TimeoutMs);
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Idle, TimeoutMs);
    m_vault->lock();
    const QByteArray remote = fakeNextcloud.file;

    // Nothing is uploaded over the newer copy unseen.
    QVERIFY(m_vault->restoreOpenedVersion(Name));
    unlock();
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyPrompt(), Vault::KeyToSync, TimeoutMs);
    QCOMPARE(fakeNextcloud.file, remote);
    answerPrompt();
    if (readable) {
        QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Idle, TimeoutMs);
        QVERIFY(titlesIn(localFile()).contains(QStringLiteral("Newer")));
        QCOMPARE(fakeNextcloud.file, localFile());
        return;
    }
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Failed, TimeoutMs);
    QCOMPARE(m_sync->problem(), Sync::OtherCredentials);
    QCOMPARE(localFile(), opened);
    QCOMPARE(fakeNextcloud.file, remote);

    // Renamed on the server, it makes room for this copy.
    fakeNextcloud.file.clear();
    m_sync->sync();
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Idle, TimeoutMs);
    QCOMPARE(fakeNextcloud.file, opened);
}

// Copies.

void HardwareKeyTest::mergesAFileThatNeedsTheKey()
{
    add();
    const QString path = m_directory->filePath(QStringLiteral("computer.kdbx"));
    QVERIFY(writeFile(path, withEntry(localFile(), QStringLiteral("Computer"))));
    QSignalSpy finished(m_vault.data(), &Vault::mergeFinished);
    QVERIFY(m_vault->mergeFile(path));
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyPrompt(), Vault::KeyToMergeFile, TimeoutMs);
    QCOMPARE(finished.count(), 0);
    int contacts = m_nfc->contacts;
    int challenges = m_nfc->challenges.size();
    answerPrompt();
    // One contact opened the file and saved the result.
    QCOMPARE(m_nfc->contacts, contacts + 1);
    QCOMPARE(m_nfc->challenges.size(), challenges + SaveChallenges + 1);
    QCOMPARE(finished.count(), 1);
    QCOMPARE(finished.first().first().toInt(), 1);
    QVERIFY(!m_vault->dirty());
    QVERIFY(titlesIn(localFile()).contains(QStringLiteral("Computer")));
    QVERIFY(m_vault->removeMergedFile());

    // A copy of the present file needs no key, and its answers serve nothing
    // later.
    QVERIFY(writeFile(path, localFile()));
    QVERIFY(m_vault->mergeFile(path));
    QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 2, TimeoutMs);
    QCOMPARE(m_vault->keyPrompt(), Vault::NoKeyPrompt);
    change(QStringLiteral("Phone"));
    QCOMPARE(m_vault->keyPrompt(), Vault::KeyToSave);
}

void HardwareKeyTest::aMergeAlsoSavesWhatWasPutOff_data()
{
    QTest::addColumn<bool>("changed");
    QTest::newRow("the file has something new") << true;
    QTest::newRow("the file has nothing new") << false;
}

void HardwareKeyTest::aMergeAlsoSavesWhatWasPutOff()
{
    QFETCH(bool, changed);
    add();
    const QString path = m_directory->filePath(QStringLiteral("computer.kdbx"));
    const QByteArray before = localFile();
    QVERIFY(writeFile(path, withEntry(before, QStringLiteral("Computer"))));
    if (!changed) {
        // An older state of this database under another seed.
        addEntry(QStringLiteral("Phone"));
        QVERIFY(writeFile(path, before));
    }
    change(QStringLiteral("Put off"));
    m_vault->cancelKey();
    QVERIFY(m_vault->mergeFile(path));
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyPrompt(), Vault::KeyToMergeFile, TimeoutMs);
    const int contacts = m_nfc->contacts;
    answerPrompt();
    QCOMPARE(m_nfc->contacts, contacts + 1);
    QVERIFY(!m_vault->dirty());
    const QStringList titles = titlesIn(localFile());
    QVERIFY(titles.contains(QStringLiteral("Put off")));
    QCOMPARE(titles.contains(QStringLiteral("Computer")), changed);
}

void HardwareKeyTest::mergesAFileWithAnotherKey()
{
    add();
    // Answers of another key for the save alone make a file for that key.
    const QByteArray other = otherKey().secrets.value(Slot);
    m_nfc->onAnswer = [other](int index, const QByteArray &challenge, QByteArray &answer) {
        if (index == 1 || index == 2)
            answer = FakeNfc::answerOf(other, challenge);
    };
    addEntry(QStringLiteral("Computer"));
    m_nfc->onAnswer = nullptr;
    const QString path = m_directory->filePath(QStringLiteral("computer.kdbx"));
    QVERIFY(QFile::rename(Databases::databasePath(Name), path));
    m_vault->lock();
    add();

    QSignalSpy finished(m_vault.data(), &Vault::mergeFinished);
    QVERIFY(m_vault->mergeFileWith(path, Password, QString(), false, Slot));
    m_vault->waitForKey();
    m_nfc->hold(otherKey());
    QTRY_COMPARE_WITH_TIMEOUT(finished.count(), 1, TimeoutMs);
    // It does not save this database, which is no mistake of the user.
    waitUntilSaved();
    QCOMPARE(m_vault->keyPrompt(), Vault::KeyToSave);
    QCOMPARE(m_vault->keyProblem(), Vault::NoError);
    answerPrompt();
    QVERIFY(!m_vault->dirty());
    QVERIFY(titlesIn(localFile()).contains(QStringLiteral("Computer")));
}

void HardwareKeyTest::cancellingAFileMerge()
{
    add();
    const QByteArray before = localFile();
    const QString path = m_directory->filePath(QStringLiteral("computer.kdbx"));
    QVERIFY(writeFile(path, withEntry(before, QStringLiteral("Computer"))));
    QSignalSpy failed(m_vault.data(), &Vault::mergeFailed);
    QVERIFY(m_vault->mergeFile(path));
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyPrompt(), Vault::KeyToMergeFile, TimeoutMs);
    m_vault->cancelKey();
    QCOMPARE(failed.count(), 1);
    QCOMPARE(failed.first().first().toInt(), int(Vault::KeyNeeded));
    QVERIFY(!m_vault->busy());
    QVERIFY(!m_vault->dirty());
    QVERIFY(!m_vault->removeMergedFile());
    QVERIFY(QFile::exists(path));
    QCOMPARE(localFile(), before);
}

void HardwareKeyTest::aLockEndsAMergePrompt()
{
    add();
    const QString path = m_directory->filePath(QStringLiteral("computer.kdbx"));
    QVERIFY(writeFile(path, withEntry(localFile(), QStringLiteral("Computer"))));
    m_vault->mergeFile(path);
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyPrompt(), Vault::KeyToMergeFile, TimeoutMs);
    m_vault->waitForKey();
    m_nfc->onChallenge = [this](int index) {
        if (index == 1)
            m_vault->lock();
    };
    m_nfc->hold(fixtureKey());
    QTRY_COMPARE(m_vault->state(), Vault::Locked);
    QCOMPARE(m_vault->error(), Vault::NoError);
    QTest::qWait(200);
    QCOMPARE(m_vault->state(), Vault::Locked);
    QVERIFY(!m_vault->merging());
    QTRY_VERIFY(everythingGivenBack());
}

void HardwareKeyTest::mergesAFileWithItsOwnKey()
{
    // The same database, but protected with a key file besides.
    add();
    QSignalSpy needsPassword(m_vault.data(), &Vault::mergeNeedsPassword);
    QSignalSpy finished(m_vault.data(), &Vault::mergeFinished);
    const QString path = Fixtures + QStringLiteral("kdbx4-hardware-key-keyfile.kdbx");
    m_vault->mergeFile(path);
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyPrompt(), Vault::KeyToMergeFile, TimeoutMs);
    answerPrompt();
    QCOMPARE(needsPassword.count(), 1);

    m_vault->mergeFileWith(path, QStringLiteral("wrong"), Fixtures + QStringLiteral("fixture.keyx"),
                           false, Slot);
    answerPrompt();
    QCOMPARE(needsPassword.count(), 2);
    m_vault->mergeFileWith(path, Password, Fixtures + QStringLiteral("fixture.keyx"), false, Slot);
    QCOMPARE(m_vault->keyPrompt(), Vault::KeyToMergeFile);
    answerPrompt();
    QCOMPARE(needsPassword.count(), 2);
    QCOMPARE(finished.count(), 1);
}

void HardwareKeyTest::mergesAFileWithTheKeyIntoADatabaseWithoutOne()
{
    m_vault->createDatabase(Name, Password, Vault::KdfStandard);
    waitUntilDecided();
    QSignalSpy finished(m_vault.data(), &Vault::mergeFinished);
    m_vault->mergeFileWith(KeyFixture, Password, QString(), false, Slot);
    QCOMPARE(m_vault->keyPrompt(), Vault::KeyToMergeFile);
    answerPrompt();
    QCOMPARE(finished.count(), 1);
    QVERIFY(!m_vault->dirty());
    // It has no hardware key now either.
    m_vault->lock();
    m_vault->unlock(Password);
    waitUntilDecided();
    QCOMPARE(m_vault->state(), Vault::Unlocked);
}

void HardwareKeyTest::syncsAChangedCopy()
{
    add();
    setUpSync();
    fakeNextcloud.store(withEntry(fakeNextcloud.file, QStringLiteral("Computer")));
    addEntry(QStringLiteral("Phone"));
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyPrompt(), Vault::KeyToSync, TimeoutMs);
    QCOMPARE(m_sync->state(), Sync::Syncing);
    const int contacts = m_nfc->contacts;
    answerPrompt();
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Idle, TimeoutMs);
    QCOMPARE(m_nfc->contacts, contacts + 1);
    QCOMPARE(fakeNextcloud.file, localFile());
    const QStringList titles = titlesIn(fakeNextcloud.file);
    QVERIFY(titles.contains(QStringLiteral("Computer")));
    QVERIFY(titles.contains(QStringLiteral("Phone")));
}

void HardwareKeyTest::aSetupWaitsForABusyVault()
{
    add();
    m_sync.reset(new Sync(m_vault.data()));
    change(QStringLiteral("Phone"));
    m_sync->setUpManually(QStringLiteral("https://cloud.example"), QStringLiteral("/Test.kdbx"),
                          QStringLiteral("user"), QStringLiteral("app password"));
    QTest::qWait(100);
    QCOMPARE(m_sync->setupState(), Sync::Checking);
    m_vault->waitForKey();
    m_nfc->hold(fixtureKey());
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->setupState(), Sync::SetupDone, TimeoutMs);
    QCOMPARE(m_sync->storedServer(), QStringLiteral("https://cloud.example"));
    QCOMPARE(m_vault->keyPrompt(), Vault::KeyToSave);
}

void HardwareKeyTest::aSyncDoesNotAskForASaveThatWasPutOff()
{
    add();
    setUpSync();
    m_vault->lock();
    fakeNextcloud.holdDownloads = true;
    unlock();
    QTRY_VERIFY(fakeNextcloud.heldDownload);
    change(QStringLiteral("Phone"));
    m_vault->cancelKey();
    fakeNextcloud.releaseDownload();
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Failed, TimeoutMs);
    QCOMPARE(m_sync->problem(), Sync::HardwareKeyNeeded);
    QCOMPARE(m_vault->keyPrompt(), Vault::NoKeyPrompt);
    QCOMPARE(fakeNextcloud.uploads.size(), 1);
    // The user's own request does.
    m_sync->sync();
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyPrompt(), Vault::KeyToSave, TimeoutMs);
    answerPrompt();
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Idle, TimeoutMs);
    QCOMPARE(fakeNextcloud.file, localFile());
    // Another path ends a sync the user asked for; the one that follows is
    // not the user's.
    fakeNextcloud.holdDownloads = true;
    m_sync->sync();
    QTRY_VERIFY(fakeNextcloud.heldDownload);
    fakeNextcloud.heldDownload = nullptr;
    fakeNextcloud.file.clear();
    m_sync->changePath(QStringLiteral("/Other.kdbx"));
    answerPrompt();
    QTRY_VERIFY_WITH_TIMEOUT(fakeNextcloud.heldDownload, TimeoutMs);
    change(QStringLiteral("Tablet"));
    m_vault->cancelKey();
    fakeNextcloud.releaseDownload();
    QTRY_VERIFY(m_sync->state() == Sync::Failed || m_vault->keyPrompt() != Vault::NoKeyPrompt);
    QCOMPARE(m_vault->keyPrompt(), Vault::NoKeyPrompt);
    QCOMPARE(m_sync->problem(), Sync::HardwareKeyNeeded);
}

void HardwareKeyTest::aSyncWithAnotherKeyAsksOnlyOnRequest()
{
    add();
    setUpSync();
    fakeNextcloud.store(withEntry(fakeNextcloud.file, QStringLiteral("Computer")));
    const QByteArray remote = fakeNextcloud.file;
    const QByteArray local = localFile();
    m_sync->sync();
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyPrompt(), Vault::KeyToSync, TimeoutMs);
    m_vault->waitForKey();
    m_nfc->hold(otherKey());
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Failed, TimeoutMs);
    QCOMPARE(m_sync->problem(), Sync::OtherCredentials);
    QCOMPARE(localFile(), local);
    addEntry(QStringLiteral("Phone"));
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Syncing, TimeoutMs);
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Failed, TimeoutMs);
    QCOMPARE(m_sync->problem(), Sync::OtherCredentials);
    QCOMPARE(m_vault->keyPrompt(), Vault::NoKeyPrompt);
    QCOMPARE(fakeNextcloud.file, remote);
    m_sync->sync();
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyPrompt(), Vault::KeyToSync, TimeoutMs);
    answerPrompt();
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Idle, TimeoutMs);
    QVERIFY(titlesIn(fakeNextcloud.file).contains(QStringLiteral("Computer")));
}

void HardwareKeyTest::aRefusedSyncAsksOnlyOnRequest()
{
    add();
    setUpSync();
    fakeNextcloud.store(withEntry(fakeNextcloud.file, QStringLiteral("Computer")));
    const QByteArray remote = fakeNextcloud.file;
    addEntry(QStringLiteral("Phone"));
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyPrompt(), Vault::KeyToSync, TimeoutMs);
    m_vault->cancelKey();
    QCOMPARE(m_sync->state(), Sync::Failed);
    QCOMPARE(m_sync->problem(), Sync::HardwareKeyNeeded);
    QVERIFY(!m_vault->dirty());

    // The sync after the next save does not ask, and uploads nothing.
    addEntry(QStringLiteral("Later"));
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Syncing, TimeoutMs);
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Failed, TimeoutMs);
    QCOMPARE(m_sync->problem(), Sync::HardwareKeyNeeded);
    QCOMPARE(m_vault->keyPrompt(), Vault::NoKeyPrompt);
    QCOMPARE(fakeNextcloud.file, remote);

    // A newer copy asks again, and so does a sync on request.
    fakeNextcloud.store(withEntry(fakeNextcloud.file, QStringLiteral("Newer")));
    addEntry(QStringLiteral("Last"));
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyPrompt(), Vault::KeyToSync, TimeoutMs);
    m_vault->cancelKey();
    m_sync->sync();
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyPrompt(), Vault::KeyToSync, TimeoutMs);
    answerPrompt();
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Idle, TimeoutMs);
    const QStringList titles = titlesIn(fakeNextcloud.file);
    for (const char *title : {"Computer", "Phone", "Later", "Newer", "Last"})
        QVERIFY(titles.contains(QLatin1String(title)));
}

void HardwareKeyTest::aSyncThatCannotSaveNeedsTheKey()
{
    add();
    setUpSync();
    change(QStringLiteral("Phone"));
    m_vault->cancelKey();
    const QByteArray remote = fakeNextcloud.file;
    m_sync->sync();
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyPrompt(), Vault::KeyToSave, TimeoutMs);
    m_vault->cancelKey();
    QCOMPARE(m_sync->state(), Sync::Failed);
    QCOMPARE(m_sync->problem(), Sync::HardwareKeyNeeded);
    QVERIFY(m_vault->dirty());
    QCOMPARE(fakeNextcloud.file, remote);
}

void HardwareKeyTest::aRefusedSaveEndsTheSyncThatWasDue()
{
    add();
    setUpSync();
    addEntry(QStringLiteral("Filler"));
    // The sync after that save is still to come.
    QCOMPARE(m_sync->state(), Sync::Syncing);
    change(QStringLiteral("Phone"));
    m_vault->cancelKey();
    QCOMPARE(m_sync->problem(), Sync::HardwareKeyNeeded);
    QTest::qWait(2500);
    QCOMPARE(m_vault->keyPrompt(), Vault::NoKeyPrompt);
    m_vault->save();
    answerPrompt();
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Idle, TimeoutMs);
    QCOMPARE(fakeNextcloud.file, localFile());
}

// With a PIN.

void HardwareKeyTest::aPinAndTheKeyReopenTheDatabase()
{
    add();
    enablePin();
    m_vault->lock();
    QVERIFY(m_vault->quickUnlockReady());
    m_vault->unlockWithPin(Pin);
    QCOMPARE(m_vault->state(), Vault::Unlocking);
    QCOMPARE(m_vault->keyState(), Vault::KeyWaiting);
    m_nfc->hold(fixtureKey());
    waitUntilDecided();
    QCOMPARE(m_vault->state(), Vault::Unlocked);
    QVERIFY(!m_vault->quickUnlockReady());
    m_nfc->takeAway();
    // It saves, and the PIN works again.
    addEntry(QStringLiteral("Phone"));
    m_vault->lock();
    QVERIFY(m_vault->quickUnlockReady());
}

void HardwareKeyTest::aKeyAloneLeavesNothingForAPin_data()
{
    QTest::addColumn<QString>("file");
    QTest::addColumn<QString>("password");
    QTest::addColumn<QString>("keyFile");
    QTest::addColumn<bool>("possible");
    QTest::newRow("password") << "kdbx4-hardware-key.kdbx" << Password << "" << true;
    QTest::newRow("password and key file")
        << "kdbx4-hardware-key-keyfile.kdbx" << Password << Fixtures + "fixture.keyx" << true;
    QTest::newRow("key alone") << "kdbx4-hardware-key-only.kdbx" << "" << "" << false;
}

void HardwareKeyTest::aKeyAloneLeavesNothingForAPin()
{
    QFETCH(QString, file);
    QFETCH(QString, password);
    QFETCH(QString, keyFile);
    QFETCH(bool, possible);
    QVERIFY(!m_vault->canSetPin());
    add(Fixtures + file, password, keyFile);
    QCOMPARE(m_vault->canSetPin(), possible);
    QSignalSpy failed(m_vault.data(), &Vault::setPinFailed);
    QVERIFY(m_vault->setPin(Pin, 6, password));
    waitUntilSaved();
    QCOMPARE(m_vault->quickUnlockHours(), possible ? 6 : 0);
    QCOMPARE(failed.count(), possible ? 0 : 1);
    QCOMPARE(m_vault->dirty(), possible);
    m_vault->lock();
    QVERIFY(!m_vault->canSetPin());
}

void HardwareKeyTest::aWrongPinEndsThePin()
{
    add();
    enablePin();
    m_vault->lock();
    m_vault->unlockWithPin(QStringLiteral("271829"));
    m_nfc->hold(fixtureKey());
    waitUntilDecided();
    QCOMPARE(m_vault->state(), Vault::Locked);
    QCOMPARE(m_vault->error(), Vault::WrongPin);
    QVERIFY(!m_vault->quickUnlockReady());
    m_vault->unlockWithPin(Pin);
    QCOMPARE(m_vault->state(), Vault::Locked);
    m_vault->unlock(Password);
    waitUntilDecided();
    QCOMPARE(m_vault->state(), Vault::Unlocked);
}

void HardwareKeyTest::anotherKeyEndsThePin()
{
    add();
    enablePin();
    m_vault->lock();
    m_vault->unlockWithPin(Pin);
    m_nfc->hold(otherKey());
    waitUntilDecided();
    QCOMPARE(m_vault->error(), Vault::WrongPin);
    QVERIFY(!m_vault->quickUnlockReady());
}

void HardwareKeyTest::withoutTheKeyThePinKeepsItsAttempt_data()
{
    QTest::addColumn<bool>("cancelled");
    QTest::newRow("no key found") << false;
    QTest::newRow("cancelled") << true;
}

void HardwareKeyTest::withoutTheKeyThePinKeepsItsAttempt()
{
    QFETCH(bool, cancelled);
    add();
    enablePin();
    m_vault->lock();
    m_vault->unlockWithPin(Pin);
    if (cancelled) {
        m_vault->cancelKey();
        QCOMPARE(m_vault->state(), Vault::Locked);
        QCOMPARE(m_vault->error(), Vault::NoError);
    } else {
        QTRY_COMPARE_WITH_TIMEOUT(m_vault->keyProblem(), Vault::KeyNotFound, TimeoutMs);
        QCOMPARE(m_vault->state(), Vault::Unlocking);
    }
    QVERIFY(m_vault->quickUnlockReady());
    m_nfc->hold(fixtureKey());
    if (cancelled)
        m_vault->unlockWithPin(Pin);
    else
        m_vault->waitForKey();
    waitUntilDecided();
    QCOMPARE(m_vault->state(), Vault::Unlocked);
}

void HardwareKeyTest::thePinExpiresWhileThePhoneWaits()
{
    add();
    enablePin();
    m_vault->lock();
    // Within the three minutes that a PIN may wait.
    bootTimeOffsetSeconds = (6 * 60 - 1) * MinuteSeconds;
    QVERIFY(m_vault->quickUnlockReady());
    m_vault->unlockWithPin(Pin);
    QTRY_COMPARE(m_nfc->parametersHeld, 1);
    bootTimeOffsetSeconds = 6 * 60 * MinuteSeconds;
    m_nfc->hold(fixtureKey());
    waitUntilDecided();
    QCOMPARE(m_vault->state(), Vault::Locked);
    QVERIFY(!m_vault->quickUnlockReady());
}

int main(int argc, char *argv[])
{
    qputenv("QT_QPA_PLATFORM", "offscreen");
    // Nothing here may reach the real buses.
    qputenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent");
    qputenv("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/nonexistent");
    QGuiApplication app(argc, argv);
    QCoreApplication::setOrganizationName(QStringLiteral("de.tordenskjold"));
    QCoreApplication::setApplicationName(QStringLiteral("sailvault-tests"));
    HardwareKeyTest test;
    return QTest::qExec(&test, argc, argv);
}

#include "tst_hardwarekey.moc"
