#ifndef FAKENEXTCLOUD_H
#define FAKENEXTCLOUD_H

#include <QByteArray>
#include <QList>

#include <functional>

// The server behind the NextcloudClient of the sync tests: one file with an
// ETag, in memory. It answers from the event loop and enforces If-Match and
// If-None-Match like Nextcloud.
struct FakeNextcloud {
    QByteArray file;
    QByteArray etag;
    int version = 0;
    int requests = 0;
    QList<QByteArray> uploads;
    // While set, downloads fail for want of a trusted certificate.
    bool untrusted = false;
    // While set, the answer to a download waits in heldDownload.
    bool holdDownloads = false;
    std::function<void()> heldDownload;

    void store(const QByteArray &data);
    void releaseDownload();
};

extern FakeNextcloud fakeNextcloud;

#endif // FAKENEXTCLOUD_H
