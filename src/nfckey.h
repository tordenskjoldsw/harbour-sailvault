#ifndef NFCKEY_H
#define NFCKEY_H

#include <QDBusConnection>
#include <QDBusObjectPath>
#include <QList>
#include <QObject>
#include <QString>
#include <QTimer>
#include <QVariantList>

#include <functional>
#include <memory>

#include "corebridge.h"

class QDBusMessage;

// How asking a key fails, next to the core's SV_* and the file statuses.
enum NfcKeyStatus {
    StatusNfcUnavailable = -20,
    StatusNfcOff = -21,
    StatusKeyNotFound = -22,
    StatusNotAKey = -23,
    StatusSlotEmpty = -24,
    StatusKeyRemoved = -25
};

// Asks a hardware key held to the phone for the answers of a request, through
// the system's NFC service. A request gets all its answers in one contact
// with one key, or it fails: answers of two keys in one request would make a
// later save unreadable.
class NfcKey : public QObject
{
    Q_OBJECT

public:
    // Tests replace the bus and shorten the wait.
    struct Access {
        std::function<QDBusConnection()> bus = &QDBusConnection::systemBus;
        int waitMs = 30 * 1000;
    };
    // SV_OK with the answered request, or another status without one.
    using Done = std::function<void(int status, CoreKeyRequest request)>;

    explicit NfcKey(const Access &access, QObject *parent = nullptr);
    ~NfcKey() override;

    // Waits for a key and asks its slot, 1 or 2. Ends an earlier wait.
    void ask(CoreKeyRequest request, int slot, const Done &done);
    // Ends the wait without calling done.
    void cancel();

signals:
    // A key was found and answers now.
    void contactStarted();

private slots:
    void onTagsChanged(const QList<QDBusObjectPath> &tags);
    void onEnabledChanged(bool enabled);

private:
    using Reply = std::function<void(const QDBusMessage &reply)>;
    struct Parameters;

    // Calls the NFC service; reply runs unless the wait ended meanwhile.
    void call(const QString &path, const QString &interface, const QString &method,
              const QVariantList &arguments, const Reply &reply);
    void send(const QString &path, const QString &interface, const QString &method);
    void listen(const QString &adapter);
    void waitForTag();
    void keepSystemFromReading();
    void startContact(const QString &tag);
    void transmit(uchar instruction, uchar parameter, const QByteArray &data,
                  const std::function<void(const QByteArray &answer, int status)> &reply);
    // Tries the applications that can answer challenges, from this one on.
    void select(size_t application);
    void answer(size_t index);
    void finish(int status);
    // Gives back everything taken from the NFC service.
    void end();

    Access m_access;
    std::unique_ptr<QDBusConnection> m_bus;
    QTimer m_timeout;
    // Bumped when a wait ends, so later replies to it are ignored.
    int m_run = 0;
    CoreKeyRequest m_request;
    int m_slot = 0;
    Done m_done;
    QString m_adapter;
    QString m_tag;
    bool m_acquired = false;
    std::shared_ptr<Parameters> m_parameters;
};

#endif // NFCKEY_H
