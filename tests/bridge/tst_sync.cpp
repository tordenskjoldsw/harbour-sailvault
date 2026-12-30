// The sync through the real Vault and core against a Nextcloud in memory:
// no change made here or on another device may get lost.
#include <QFile>
#include <QGuiApplication>
#include <QScopedPointer>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QtTest>

#include "databases.h"
#include "fakenextcloud.h"
#include "sync.h"
#include "vault.h"

namespace {

const int TimeoutMs = 30000;
const QString Password = QStringLiteral("made-up master password");
const QString Name = QStringLiteral("Test");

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

// A weak password, so that the password report lists the entry.
QVariantMap entry(const QString &title)
{
    QVariantMap fields;
    fields.insert(QStringLiteral("Title"), title);
    fields.insert(QStringLiteral("Password"), QStringLiteral("pin1"));
    return fields;
}

} // namespace

class SyncTest : public QObject
{
    Q_OBJECT

private slots:
    void init();
    void cleanup();
    void mergesChangesOfBothSides();
    void savesAnEarlierMergeBeforeItCountsAsSynced();
    void uploadsAnEditWhoseSaveFailed_data();
    void uploadsAnEditWhoseSaveFailed();
    void savesAFailedEditAfterAPasswordReport();
    void mergesAnOlderCopyAddedUnderTheSameName();
    void forgetsTheSyncOfARemovedDatabase();
    void aDownloadWaitsForAFileMerge_data();
    void aDownloadWaitsForAFileMerge();
    void aDownloadIsMergedAfterAPasswordReport();
    void aSyncDoesNotTurnAPinOnAgain();
    void aNewPathKeepsAConfirmation();
    void aNewPathConfirmsNothing();
    void aNewCertificateConfirmsNothing_data();
    void aNewCertificateConfirmsNothing();

private:
    // Another device: opens file and returns the titles of its entries;
    // with a title, adds an entry first and stores the result in edited.
    QStringList openElsewhere(const QByteArray &file, const QString &title = QString(),
                              QByteArray *edited = nullptr);
    QByteArray withEntry(const QByteArray &file, const QString &title);
    QByteArray localFile() const;
    void add(const QString &title);
    void waitUntilSynced();
    // A file in place of the backup directory keeps saves from working.
    void breakSaves();
    void repairSaves();

    QScopedPointer<QTemporaryDir> m_directory;
    QScopedPointer<Vault> m_vault;
    QScopedPointer<Sync> m_sync;
    int m_devices = 0;
};

void SyncTest::init()
{
    fakeNextcloud = FakeNextcloud();
    m_directory.reset(new QTemporaryDir);
    QVERIFY(m_directory->isValid());
    useHome(m_directory->filePath(QStringLiteral("phone")));
    m_vault.reset(new Vault);
    m_vault->createDatabase(Name, Password, Vault::KdfStandard);
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->state(), Vault::Unlocked, TimeoutMs);
    m_sync.reset(new Sync(m_vault.data()));
    m_sync->setUpManually(QStringLiteral("https://cloud.example"), QStringLiteral("/Test.kdbx"),
                          QStringLiteral("user"), QStringLiteral("app password"));
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->setupState(), Sync::SetupDone, TimeoutMs);
    waitUntilSynced();
    QCOMPARE(fakeNextcloud.uploads.size(), 1);
}

void SyncTest::cleanup()
{
    m_sync.reset();
    m_vault.reset();
    m_directory.reset();
}

QStringList SyncTest::openElsewhere(const QByteArray &file, const QString &title,
                                    QByteArray *edited)
{
    const QString home = m_directory->filePath(QStringLiteral("device-%1").arg(++m_devices));
    const QString path = home + QStringLiteral(".kdbx");
    QStringList titles;
    useHome(home);
    {
        Vault vault;
        if (!writeFile(path, file))
            return titles;
        vault.setSourcePath(path);
        vault.addDatabase(Name, Password, Vault::KdfStandard);
        QTest::qWaitFor([&vault] { return vault.state() == Vault::Unlocked; }, TimeoutMs);
        if (!title.isEmpty()) {
            vault.addEntry(QString(), entry(title));
            QTest::qWaitFor([&vault] { return !vault.busy(); }, TimeoutMs);
        }
        if (edited)
            *edited = readFile(Databases::databasePath(Name));
        QSignalSpy finished(&vault, &Vault::passwordReportFinished);
        if (vault.startPasswordReport() && finished.wait(TimeoutMs)) {
            for (const QVariant &item : finished.first().first().toList())
                titles.append(item.toMap().value(QStringLiteral("title")).toString());
        }
    }
    useHome(m_directory->filePath(QStringLiteral("phone")));
    return titles;
}

QByteArray SyncTest::withEntry(const QByteArray &file, const QString &title)
{
    QByteArray edited;
    openElsewhere(file, title, &edited);
    return edited;
}

QByteArray SyncTest::localFile() const
{
    return readFile(Databases::databasePath(Name));
}

void SyncTest::add(const QString &title)
{
    QVERIFY(m_vault->addEntry(QString(), entry(title)));
    QTRY_VERIFY_WITH_TIMEOUT(!m_vault->busy(), TimeoutMs);
}

void SyncTest::waitUntilSynced()
{
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Idle, TimeoutMs);
}

void SyncTest::mergesChangesOfBothSides()
{
    fakeNextcloud.store(withEntry(fakeNextcloud.file, QStringLiteral("Computer")));
    add(QStringLiteral("Phone"));
    waitUntilSynced();

    const QStringList titles = openElsewhere(fakeNextcloud.file);
    QVERIFY(titles.contains(QStringLiteral("Computer")));
    QVERIFY(titles.contains(QStringLiteral("Phone")));
    QCOMPARE(fakeNextcloud.file, localFile());
}

void SyncTest::breakSaves()
{
    const QString backups = Databases::backupDirectory();
    QVERIFY(QFile::rename(backups, backups + QStringLiteral("-moved")));
    QVERIFY(writeFile(backups, "x"));
}

void SyncTest::repairSaves()
{
    const QString backups = Databases::backupDirectory();
    QVERIFY(QFile::remove(backups));
    QVERIFY(QFile::rename(backups + QStringLiteral("-moved"), backups));
}

void SyncTest::savesAnEarlierMergeBeforeItCountsAsSynced()
{
    fakeNextcloud.store(withEntry(fakeNextcloud.file, QStringLiteral("Computer")));
    const QByteArray computerFile = fakeNextcloud.file;
    breakSaves();
    m_sync->sync();
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Failed, TimeoutMs);
    // The merge is in memory now, so this one brings nothing new.
    m_sync->sync();
    QCOMPARE(m_sync->state(), Sync::Syncing);
    QTRY_VERIFY_WITH_TIMEOUT(m_sync->state() != Sync::Syncing, TimeoutMs);
    QCOMPARE(m_sync->state(), Sync::Failed);
    QCOMPARE(fakeNextcloud.file, computerFile);

    // What was only in memory is gone; the server still has it.
    repairSaves();
    m_vault->lock();
    QCOMPARE(m_vault->error(), Vault::ChangesDiscarded);
    m_vault->unlock(Password);
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->state(), Vault::Unlocked, TimeoutMs);
    waitUntilSynced();
    add(QStringLiteral("Phone"));
    waitUntilSynced();
    const QStringList titles = openElsewhere(fakeNextcloud.file);
    QVERIFY(titles.contains(QStringLiteral("Computer")));
    QVERIFY(titles.contains(QStringLiteral("Phone")));
}

void SyncTest::uploadsAnEditWhoseSaveFailed_data()
{
    QTest::addColumn<bool>("onServer");
    QTest::addColumn<bool>("changedOnServer");
    QTest::newRow("changed on the server") << true << true;
    QTest::newRow("unchanged on the server") << true << false;
    QTest::newRow("missing on the server") << false << false;
}

void SyncTest::uploadsAnEditWhoseSaveFailed()
{
    QFETCH(bool, onServer);
    QFETCH(bool, changedOnServer);
    if (changedOnServer)
        fakeNextcloud.store(withEntry(fakeNextcloud.file, QStringLiteral("Computer")));
    if (!onServer)
        fakeNextcloud.file.clear();
    breakSaves();
    add(QStringLiteral("Phone"));
    QVERIFY(m_vault->dirty());
    repairSaves();
    m_sync->sync();
    waitUntilSynced();

    QVERIFY(!m_vault->dirty());
    const QStringList titles = openElsewhere(fakeNextcloud.file);
    QCOMPARE(titles.contains(QStringLiteral("Computer")), changedOnServer);
    QVERIFY(titles.contains(QStringLiteral("Phone")));
}

void SyncTest::savesAFailedEditAfterAPasswordReport()
{
    breakSaves();
    add(QStringLiteral("Phone"));
    QVERIFY(m_vault->dirty());
    repairSaves();
    fakeNextcloud.holdDownloads = true;
    m_sync->sync();
    QTRY_VERIFY_WITH_TIMEOUT(fakeNextcloud.heldDownload, TimeoutMs);
    // The vault cannot save while the report runs.
    QVERIFY(m_vault->startPasswordReport());
    fakeNextcloud.releaseDownload();

    QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Idle, 20000);
    QVERIFY(!m_vault->dirty());
    QVERIFY(openElsewhere(fakeNextcloud.file).contains(QStringLiteral("Phone")));
}

void SyncTest::mergesAnOlderCopyAddedUnderTheSameName()
{
    const QString copy = m_directory->filePath(QStringLiteral("older.kdbx"));
    QVERIFY(writeFile(copy, localFile()));
    add(QStringLiteral("Newer"));
    waitUntilSynced();
    m_vault->lock();
    // Without removeDatabase, as after a removal by a version that kept the
    // state of the last sync.
    QVERIFY(QFile::remove(Databases::databasePath(Name)));

    m_vault->setSourcePath(copy);
    m_vault->addDatabase(Name, Password, Vault::KdfStandard);
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->state(), Vault::Unlocked, TimeoutMs);
    // The configuration came with the file and needs a confirmation again.
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->problem(), Sync::Unconfirmed, TimeoutMs);
    m_sync->confirmConfiguration();
    waitUntilSynced();
    QVERIFY(openElsewhere(fakeNextcloud.file).contains(QStringLiteral("Newer")));
    QVERIFY(openElsewhere(localFile()).contains(QStringLiteral("Newer")));
}

void SyncTest::forgetsTheSyncOfARemovedDatabase()
{
    QVERIFY(readFile(Databases::settingsPath()).contains("cloud.example"));
    m_vault->lock();
    QVERIFY(m_vault->removeDatabase(Name));
    QVERIFY(!readFile(Databases::settingsPath()).contains("cloud.example"));
}

void SyncTest::aDownloadWaitsForAFileMerge_data()
{
    QTest::addColumn<bool>("fileChanges");
    QTest::newRow("the file brings changes") << true;
    QTest::newRow("the file brings nothing") << false;
}

void SyncTest::aDownloadWaitsForAFileMerge()
{
    QFETCH(bool, fileChanges);
    const QString path = m_directory->filePath(QStringLiteral("merge.kdbx"));
    QVERIFY(writeFile(path, fileChanges ? withEntry(localFile(), QStringLiteral("File"))
                                        : localFile()));
    fakeNextcloud.store(withEntry(fakeNextcloud.file, QStringLiteral("Computer")));
    fakeNextcloud.uploads.clear();
    fakeNextcloud.holdDownloads = true;
    m_sync->sync();
    QTRY_VERIFY_WITH_TIMEOUT(fakeNextcloud.heldDownload, TimeoutMs);
    add(QStringLiteral("Phone"));

    QSignalSpy finished(m_vault.data(), &Vault::mergeFinished);
    m_vault->mergeFile(path);
    QVERIFY(m_vault->merging());
    fakeNextcloud.releaseDownload();
    QTRY_VERIFY_WITH_TIMEOUT(!m_vault->busy(), TimeoutMs);
    waitUntilSynced();

    QCOMPARE(finished.count(), 1);
    QVERIFY(!m_vault->dirty());
    QVERIFY(!fakeNextcloud.uploads.isEmpty());
    // No upload, not even one a later upload corrects, drops the change.
    for (const QByteArray &upload : fakeNextcloud.uploads)
        QVERIFY(openElsewhere(upload).contains(QStringLiteral("Computer")));
    const QStringList titles = openElsewhere(fakeNextcloud.file);
    QVERIFY(titles.contains(QStringLiteral("Phone")));
    QCOMPARE(titles.contains(QStringLiteral("File")), fileChanges);
}

void SyncTest::aDownloadIsMergedAfterAPasswordReport()
{
    fakeNextcloud.store(withEntry(fakeNextcloud.file, QStringLiteral("Computer")));
    fakeNextcloud.holdDownloads = true;
    m_sync->sync();
    QTRY_VERIFY_WITH_TIMEOUT(fakeNextcloud.heldDownload, TimeoutMs);
    QVERIFY(m_vault->startPasswordReport());
    fakeNextcloud.releaseDownload();

    QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Idle, 20000);
    QVERIFY(openElsewhere(localFile()).contains(QStringLiteral("Computer")));
}

void SyncTest::aSyncDoesNotTurnAPinOnAgain()
{
    QVERIFY(m_vault->setPin(QStringLiteral("271828"), 6, Password));
    QTRY_COMPARE_WITH_TIMEOUT(m_vault->quickUnlockHours(), 6, TimeoutMs);
    waitUntilSynced();
    // The other device edits a copy in which the PIN is still on.
    fakeNextcloud.store(withEntry(fakeNextcloud.file, QStringLiteral("Elsewhere")));
    QVERIFY(m_vault->disableQuickUnlock());
    waitUntilSynced();

    QVERIFY(openElsewhere(localFile()).contains(QStringLiteral("Elsewhere")));
    QCOMPARE(m_vault->quickUnlockHours(), 0);
}

void SyncTest::aNewPathKeepsAConfirmation()
{
    m_sync->changePath(QStringLiteral("/Other.kdbx"));
    QTRY_COMPARE_WITH_TIMEOUT(fakeNextcloud.uploads.size(), 2, TimeoutMs);
    waitUntilSynced();
    QVERIFY(m_sync->storedSettingsConfirmed());
}

void SyncTest::aNewPathConfirmsNothing()
{
    // As if the sync settings had come with a file.
    QVERIFY(Databases::forgetSync(Name));
    fakeNextcloud.requests = 0;
    m_sync->changePath(QStringLiteral("/Other.kdbx"));
    QTRY_VERIFY_WITH_TIMEOUT(!m_vault->busy(), TimeoutMs);
    QTRY_VERIFY_WITH_TIMEOUT(m_sync->state() != Sync::Syncing, TimeoutMs);
    QVERIFY(!m_sync->storedSettingsConfirmed());
    QCOMPARE(m_sync->problem(), Sync::Unconfirmed);
    QVERIFY(m_sync->takeConfirmationRequest());
    QCOMPARE(fakeNextcloud.requests, 0);
    QCOMPARE(m_sync->storedPath(), QStringLiteral("/Other.kdbx"));

    m_sync->confirmConfiguration();
    waitUntilSynced();
    QVERIFY(fakeNextcloud.requests > 0);
}

void SyncTest::aNewCertificateConfirmsNothing_data()
{
    QTest::addColumn<bool>("confirmed");
    QTest::newRow("confirmed before") << true;
    QTest::newRow("not confirmed before") << false;
}

void SyncTest::aNewCertificateConfirmsNothing()
{
    QFETCH(bool, confirmed);
    fakeNextcloud.untrusted = true;
    m_sync->sync();
    QTRY_COMPARE_WITH_TIMEOUT(m_sync->state(), Sync::Failed, TimeoutMs);
    QCOMPARE(m_sync->problem(), Sync::CertificateUnknown);
    if (!confirmed)
        QVERIFY(Databases::forgetSync(Name));
    fakeNextcloud.untrusted = false;
    fakeNextcloud.requests = 0;
    m_sync->trustCertificate();

    QCOMPARE(m_sync->storedSettingsConfirmed(), confirmed);
    QTRY_VERIFY_WITH_TIMEOUT(!m_vault->busy(), TimeoutMs);
    QTRY_VERIFY_WITH_TIMEOUT(m_sync->state() != Sync::Syncing, TimeoutMs);
    QCOMPARE(m_sync->state(), confirmed ? Sync::Idle : Sync::Failed);
    QCOMPARE(fakeNextcloud.requests > 0, confirmed);
}

int main(int argc, char *argv[])
{
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QGuiApplication app(argc, argv);
    QCoreApplication::setOrganizationName(QStringLiteral("de.tordenskjold"));
    QCoreApplication::setApplicationName(QStringLiteral("sailvault-tests"));
    SyncTest test;
    return QTest::qExec(&test, argc, argv);
}

#include "tst_sync.moc"
