#ifndef FAKENFC_H
#define FAKENFC_H

#include <QByteArray>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusVirtualObject>
#include <QList>
#include <QMap>
#include <QProcess>
#include <QStringList>
#include <QTemporaryDir>

#include <functional>

// A D-Bus daemon of the test's own, which knows no other services.
class PrivateBus
{
public:
    ~PrivateBus();
    bool start();
    QDBusConnection connect(const QString &name) const;

private:
    QTemporaryDir m_directory;
    QProcess m_daemon;
    QString m_address;
};

// A key in software, a YubiKey unless told otherwise: each slot that is set up answers HMAC-SHA1 in
// variable-length mode, which drops the padding at the end of a challenge.
struct FakeKey {
    QMap<int, QByteArray> secrets;
    bool isoDep = true;
    bool selectable = true;
    // The name of its application and what that answers when selected.
    QByteArray application = QByteArray::fromHex("a0000005272001");
    QByteArray selectAnswer = QByteArray::fromHex("050403010500");
};

// The system's NFC service with one adapter, as far as the app uses it.
class FakeNfc : public QDBusVirtualObject
{
    Q_OBJECT

public:
    // Call after the settings below; the service is gone with the object.
    bool start(const QDBusConnection &bus);
    ~FakeNfc() override;

    static QByteArray answerOf(const QByteArray &secret, const QByteArray &challenge);

    // The only tag in the field from now on.
    void hold(const FakeKey &key);
    // One more, listed after those already there.
    void holdBesides(const FakeKey &key);
    void takeAway();
    void takeAwayFirst();
    // Answers the RequestParams that holdsParametersBack kept waiting.
    void answerParameters();
    void setEnabled(bool on);

    QString introspect(const QString &path) const override;
    bool handleMessage(const QDBusMessage &message, const QDBusConnection &connection) override;

    bool hasAdapter = true;
    bool enabled = true;
    bool hasParameters = true;
    bool refusesAcquire = false;
    // Calls of this method get no answer, or one of the wrong kind.
    QString silentMethod;
    QString garbledMethod;
    bool holdsParametersBack = false;
    // The answer to a challenge has this many bytes.
    int answerLength = 20;
    // The key is taken away instead of answering this challenge of a contact.
    int takeAwayAt = -1;
    // Runs before each challenge is answered.
    std::function<void(int index)> onChallenge;
    // May change each answer.
    std::function<void(int index, const QByteArray &challenge, QByteArray &answer)> onAnswer;

    int contacts = 0;
    // Of the present tag; its lock goes with it.
    int acquired = 0;
    int parametersHeld = 0;
    int requestedParameters = 0;
    QList<QByteArray> challenges;
    // The applications asked for, of all contacts.
    QList<QByteArray> selections;

private:
    QStringList tags() const;
    void announceTags();
    void transmit(const QDBusMessage &message);
    void reply(const QDBusMessage &message, const QVariantList &values = QVariantList());
    void refuse(const QDBusMessage &message, const QString &error);

    QDBusConnection m_bus{QString()};
    QMap<QString, FakeKey> m_held;
    int m_tag = 0;
    QList<QDBusMessage> m_heldBack;
    int m_challenge = 0;
};

#endif // FAKENFC_H
