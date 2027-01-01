#include "fakenfc.h"

#include <QCryptographicHash>
#include <QDBusMessage>
#include <QDBusMetaType>
#include <QDBusObjectPath>
#include <QFile>
#include <QMessageAuthenticationCode>

namespace {

const QString Service = QStringLiteral("org.sailfishos.nfc.daemon");
const QString Adapter = QStringLiteral("/nfc0");
const QString AdapterInterface = QStringLiteral("org.sailfishos.nfc.Adapter");
const int StartTimeoutMs = 5000;

QByteArray withoutPadding(QByteArray challenge)
{
    const char padding = challenge.at(challenge.size() - 1);
    while (challenge.endsWith(padding))
        challenge.chop(1);
    return challenge;
}

QVariant paths(const QStringList &names)
{
    QList<QDBusObjectPath> list;
    for (const QString &name : names)
        list.append(QDBusObjectPath(name));
    return QVariant::fromValue(list);
}

} // namespace

PrivateBus::~PrivateBus()
{
    m_daemon.terminate();
    m_daemon.waitForFinished(StartTimeoutMs);
}

bool PrivateBus::start()
{
    QFile config(m_directory.filePath(QStringLiteral("bus.conf")));
    if (!config.open(QIODevice::WriteOnly))
        return false;
    config.write("<!DOCTYPE busconfig PUBLIC \"-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN\""
                 " \"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">"
                 "<busconfig><type>session</type><listen>unix:dir="
                 + QFile::encodeName(m_directory.path())
                 + "</listen><policy context=\"default\"><allow send_destination=\"*\""
                   " eavesdrop=\"true\"/><allow eavesdrop=\"true\"/><allow own=\"*\"/></policy>"
                   "</busconfig>");
    config.close();
    m_daemon.start(QStringLiteral("dbus-daemon"),
                   {QStringLiteral("--nofork"), QStringLiteral("--print-address"),
                    QStringLiteral("--config-file=") + config.fileName()});
    if (!m_daemon.waitForReadyRead(StartTimeoutMs))
        return false;
    m_address = QString::fromLatin1(m_daemon.readLine()).trimmed();
    return !m_address.isEmpty();
}

QDBusConnection PrivateBus::connect(const QString &name) const
{
    return QDBusConnection::connectToBus(m_address, name);
}

bool FakeNfc::start(const QDBusConnection &bus)
{
    qDBusRegisterMetaType<QList<QDBusObjectPath>>();
    m_bus = bus;
    return m_bus.registerVirtualObject(QStringLiteral("/"), this, QDBusConnection::SubPath)
        && m_bus.registerService(Service);
}

FakeNfc::~FakeNfc()
{
    m_bus.unregisterService(Service);
    m_bus.unregisterObject(QStringLiteral("/"), QDBusConnection::UnregisterTree);
}

void FakeNfc::hold(const FakeKey &key)
{
    m_held.clear();
    acquired = 0;
    holdBesides(key);
}

void FakeNfc::holdBesides(const FakeKey &key)
{
    m_held.insert(Adapter + QStringLiteral("/tag%1").arg(++m_tag, 5, 10, QLatin1Char('0')), key);
    announceTags();
}

void FakeNfc::takeAway()
{
    m_held.clear();
    acquired = 0;
    announceTags();
}

void FakeNfc::takeAwayFirst()
{
    m_held.erase(m_held.begin());
    acquired = 0;
    announceTags();
}

void FakeNfc::answerParameters()
{
    for (const QDBusMessage &message : m_heldBack) {
        ++parametersHeld;
        reply(message, {7u});
    }
    m_heldBack.clear();
}

void FakeNfc::setEnabled(bool on)
{
    enabled = on;
    QDBusMessage signal = QDBusMessage::createSignal(Adapter, AdapterInterface,
                                                     QStringLiteral("EnabledChanged"));
    signal.setArguments({on});
    m_bus.send(signal);
}

QStringList FakeNfc::tags() const
{
    return m_held.keys();
}

void FakeNfc::announceTags()
{
    QDBusMessage signal = QDBusMessage::createSignal(Adapter, AdapterInterface,
                                                     QStringLiteral("TagsChanged"));
    signal.setArguments({paths(tags())});
    m_bus.send(signal);
}

QString FakeNfc::introspect(const QString &) const
{
    return QString();
}

void FakeNfc::reply(const QDBusMessage &message, const QVariantList &values)
{
    m_bus.send(message.createReply(values));
}

void FakeNfc::refuse(const QDBusMessage &message, const QString &error)
{
    m_bus.send(message.createErrorReply(QStringLiteral("org.sailfishos.nfc.Error.") + error,
                                        error));
}

bool FakeNfc::handleMessage(const QDBusMessage &message, const QDBusConnection &)
{
    const QString method = message.member();
    if (method == silentMethod)
        return true;
    if (method == garbledMethod) {
        reply(message, {QStringLiteral("garbled")});
        return true;
    }
    if (method == QLatin1String("GetAdapters")) {
        reply(message, {paths(hasAdapter ? QStringList(Adapter) : QStringList())});
    } else if (method == QLatin1String("GetEnabled")) {
        reply(message, {enabled});
    } else if (method == QLatin1String("GetTags")) {
        reply(message, {paths(tags())});
    } else if (method == QLatin1String("RequestParams")) {
        if (!hasParameters)
            return false;
        ++requestedParameters;
        if (holdsParametersBack) {
            m_heldBack.append(message);
            return true;
        }
        ++parametersHeld;
        reply(message, {7u});
    } else if (method == QLatin1String("ReleaseParams")) {
        if (message.arguments().value(0).toUInt() == 7u)
            --parametersHeld;
        reply(message);
    } else if (!tags().contains(message.path())) {
        refuse(message, QStringLiteral("NotFound"));
    } else if (method == QLatin1String("GetInterfaces")) {
        QStringList interfaces(QStringLiteral("org.sailfishos.nfc.Tag"));
        if (m_held.value(message.path()).isoDep)
            interfaces.append(QStringLiteral("org.sailfishos.nfc.IsoDep"));
        reply(message, {interfaces});
    } else if (method == QLatin1String("Acquire")) {
        if (refusesAcquire) {
            refuse(message, QStringLiteral("Failed"));
            return true;
        }
        ++acquired;
        reply(message);
    } else if (method == QLatin1String("Release")) {
        --acquired;
        reply(message);
    } else if (method == QLatin1String("Transmit")) {
        transmit(message);
    } else {
        return false;
    }
    return true;
}

QByteArray FakeNfc::answerOf(const QByteArray &secret, const QByteArray &challenge)
{
    return QMessageAuthenticationCode::hash(withoutPadding(challenge), secret,
                                            QCryptographicHash::Sha1);
}

void FakeNfc::transmit(const QDBusMessage &message)
{
    const auto answer = [&](const QByteArray &data, int status) {
        reply(message, {data, QVariant::fromValue<uchar>(status >> 8),
                        QVariant::fromValue<uchar>(status & 0xff)});
    };
    const QVariantList arguments = message.arguments();
    const int instruction = arguments.at(1).value<uchar>();
    const int parameter = arguments.at(2).value<uchar>();
    const QByteArray data = arguments.at(4).toByteArray();
    const FakeKey key = m_held.value(message.path());
    if (instruction == 0xa4) {
        // Each contact starts with the application of a YubiKey.
        if (data == FakeKey().application)
            ++contacts;
        selections.append(data);
        m_challenge = 0;
        if (key.selectable && data == key.application)
            answer(key.selectAnswer, 0x9000);
        else
            answer(QByteArray(), 0x6a82);
        return;
    }
    const int index = m_challenge++;
    if (index == takeAwayAt) {
        refuse(message, QStringLiteral("Failed"));
        takeAway();
        return;
    }
    if (onChallenge)
        onChallenge(index);
    const QByteArray secret = key.secrets.value(parameter == 0x38 ? 2 : parameter == 0x30 ? 1 : 0);
    if (secret.isEmpty()) {
        answer(QByteArray(), 0x9000);
        return;
    }
    challenges.append(data);
    QByteArray answered = answerOf(secret, data).leftJustified(answerLength, '\0', true);
    if (onAnswer)
        onAnswer(index, data, answered);
    answer(answered, 0x9000);
}
