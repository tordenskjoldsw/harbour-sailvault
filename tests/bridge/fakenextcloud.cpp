// Implements NextcloudClient without a network, in place of
// src/nextcloud.cpp.
#include "fakenextcloud.h"

#include <QTimer>

#include "nextcloud.h"

FakeNextcloud fakeNextcloud;

void FakeNextcloud::store(const QByteArray &data)
{
    file = data;
    etag = "\"" + QByteArray::number(++version) + "\"";
}

void FakeNextcloud::releaseDownload()
{
    const std::function<void()> answer = heldDownload;
    heldDownload = nullptr;
    holdDownloads = false;
    answer();
}

NextcloudClient::NextcloudClient(QObject *parent)
    : QObject(parent)
    , m_network(nullptr)
    , m_pollTimer(nullptr)
{
}

NextcloudClient::~NextcloudClient() = default;

void NextcloudClient::setAccount(const Account &account)
{
    m_account = account;
}

void NextcloudClient::clearAccount()
{
    m_account = Account();
}

QByteArray NextcloudClient::lastFingerprint() const
{
    return QByteArray(32, 'c');
}

void NextcloudClient::userId(const UserId &done)
{
    ++fakeNextcloud.requests;
    QTimer::singleShot(0, this, [done] { done(Ok, QStringLiteral("user")); });
}

void NextcloudClient::download(const QString &, const QString &, const QByteArray &ifNoneMatch,
                               const Downloaded &done)
{
    ++fakeNextcloud.requests;
    const auto answer = [ifNoneMatch, done] {
        if (fakeNextcloud.untrusted)
            done(CertificateUntrusted, QByteArray(), QByteArray());
        else if (fakeNextcloud.file.isEmpty())
            done(NotFound, QByteArray(), QByteArray());
        else if (ifNoneMatch == fakeNextcloud.etag)
            done(NotModified, QByteArray(), QByteArray());
        else
            done(Ok, fakeNextcloud.file, fakeNextcloud.etag);
    };
    if (fakeNextcloud.holdDownloads)
        fakeNextcloud.heldDownload = answer;
    else
        QTimer::singleShot(0, this, answer);
}

void NextcloudClient::upload(const QString &, const QString &, const QByteArray &data,
                             const QByteArray &ifMatch, const Uploaded &done)
{
    ++fakeNextcloud.requests;
    QTimer::singleShot(0, this, [data, ifMatch, done] {
        const bool matches = ifMatch.isEmpty() ? fakeNextcloud.file.isEmpty()
                                               : ifMatch == fakeNextcloud.etag;
        if (!matches) {
            done(PreconditionFailed, QByteArray());
            return;
        }
        fakeNextcloud.store(data);
        fakeNextcloud.uploads.append(data);
        done(Ok, fakeNextcloud.etag);
    });
}

void NextcloudClient::createFolder(const QString &, const QString &, const Done &done)
{
    QTimer::singleShot(0, this, [done] { done(Ok); });
}

void NextcloudClient::startLogin(const LoginStarted &, const LoginGranted &)
{
}

void NextcloudClient::cancelLogin()
{
}

void NextcloudClient::abortAll()
{
}

void NextcloudClient::poll()
{
}
