#include "nfckey.h"

#include <QDBusArgument>
#include <QDBusMessage>
#include <QDBusMetaType>
#include <QDBusPendingCallWatcher>
#include <QStringList>
#include <QVariantMap>

namespace {

const QString Service = QStringLiteral("org.sailfishos.nfc.daemon");
const QString DaemonInterface = QStringLiteral("org.sailfishos.nfc.Daemon");
const QString AdapterInterface = QStringLiteral("org.sailfishos.nfc.Adapter");
const QString TagInterface = QStringLiteral("org.sailfishos.nfc.Tag");
const QString IsoDepInterface = QStringLiteral("org.sailfishos.nfc.IsoDep");

const int CallTimeoutMs = 3000;
// The D-Bus library's value for a call that never times out.
const int NoTimeout = 0x7fffffff;
// About 25 ms per challenge, so this is ample for a full request.
const int ContactTimeoutMs = 10 * 1000;
const int MaxObjects = 16;
const int MaxInterfaces = 32;

const uchar SelectInstruction = 0xa4;
const uchar SelectByName = 0x04;
const uchar ChallengeInstruction = 0x01;
const uchar HmacSlot1 = 0x30;
const uchar HmacSlot2 = 0x38;
const int StatusWordOk = 0x9000;
// The key answers the selection with its status, firmware version first.
const int MinSelectAnswer = 3;
const int MaxSelectAnswer = 256;
const char SerialNumberTag = '\x8f';
const int SerialNumberLength = 4;

// An application on a key that answers challenges the way a YubiKey does.
struct Application {
    QByteArray name;
    // Whether other keys have an application of this name that does not.
    bool shared;
};

// The names KeePassXC tries, in its order.
const Application Applications[] = {
    {QByteArray::fromHex("a0000005272001"), false}, // YubiKey
    {QByteArray::fromHex("a0000005272101"), true}, // Nitrokey 3
    {QByteArray::fromHex("a0000006170007534eaf01"), false}, // Fidesmo
};
const size_t ApplicationCount = sizeof(Applications) / sizeof(Applications[0]);

// A Nitrokey names its serial number when it is selected. The one-time
// password application of a YubiKey has the same name and no such field; to it
// a challenge is the command that stores an account, so it must not get one.
bool namesSerialNumber(const QByteArray &answer)
{
    int position = 0;
    while (position + 2 <= answer.size()) {
        const int length = static_cast<uchar>(answer.at(position + 1));
        if (answer.at(position) == SerialNumberTag)
            return length == SerialNumberLength && position + 2 + length <= answer.size();
        position += 2 + length;
    }
    return false;
}

bool answersChallenges(const Application &application, const QByteArray &answer, int status)
{
    return status == StatusWordOk && answer.size() >= MinSelectAnswer
        && answer.size() <= MaxSelectAnswer && (!application.shared || namesSerialNumber(answer));
}

bool isObjectPath(const QString &path)
{
    return path.startsWith(QLatin1Char('/')) && path.size() > 1 && path.size() <= 255;
}

// The first of a list of object paths, or empty when there is none or the
// reply is something else.
QString firstPath(const QDBusMessage &reply)
{
    if (reply.type() != QDBusMessage::ReplyMessage || reply.signature() != QLatin1String("ao"))
        return QString();
    const auto paths = qdbus_cast<QList<QDBusObjectPath>>(reply.arguments().first());
    if (paths.isEmpty() || paths.size() > MaxObjects || !isObjectPath(paths.first().path()))
        return QString();
    return paths.first().path();
}

// Wipes the bytes the message itself holds, not a detached copy. Copies in
// the D-Bus library are out of reach.
void wipeShared(const QByteArray &bytes)
{
    if (!bytes.isEmpty())
        explicit_bzero(const_cast<char *>(bytes.constData()), static_cast<size_t>(bytes.size()));
}

void wipeAnswer(const QDBusMessage &reply)
{
    if (reply.type() != QDBusMessage::ReplyMessage || reply.signature() != QLatin1String("ayyy"))
        return;
    wipeShared(reply.arguments().first().toByteArray());
}

QDBusMessage methodCall(const QString &path, const QString &interface, const QString &method,
                        const QVariantList &arguments = QVariantList())
{
    QDBusMessage message = QDBusMessage::createMethodCall(Service, path, interface, method);
    message.setArguments(arguments);
    return message;
}

} // namespace

// The NFC parameters requested for the wait. The id to release them with
// may arrive only after the wait ended.
struct NfcKey::Parameters {
    Parameters(const QDBusConnection &bus, const QString &adapter) : bus(bus), adapter(adapter) {}

    QDBusConnection bus;
    QString adapter;
    uint id = 0;
    bool ended = false;

    void release()
    {
        ended = true;
        if (id == 0)
            return;
        bus.send(methodCall(adapter, AdapterInterface, QStringLiteral("ReleaseParams"), {id}));
        id = 0;
    }
};

NfcKey::NfcKey(const Access &access, QObject *parent)
    : QObject(parent)
    , m_access(access)
{
    qDBusRegisterMetaType<QList<QDBusObjectPath>>();
    m_timeout.setSingleShot(true);
    connect(&m_timeout, &QTimer::timeout, this,
            [this] { finish(m_tag.isEmpty() ? StatusKeyNotFound : StatusKeyRemoved); });
}

NfcKey::~NfcKey()
{
    cancel();
}

void NfcKey::ask(CoreKeyRequest request, int slot, const Done &done)
{
    cancel();
    m_request = std::move(request);
    m_slot = slot;
    m_done = done;
    m_bus.reset(new QDBusConnection(m_access.bus()));
    m_timeout.start(m_access.waitMs);
    if (!m_bus->isConnected()) {
        // Not from here: the caller has not returned yet.
        const int run = m_run;
        QTimer::singleShot(0, this, [this, run] {
            if (run == m_run)
                finish(StatusNfcUnavailable);
        });
        return;
    }
    call(QStringLiteral("/"), DaemonInterface, QStringLiteral("GetAdapters"), QVariantList(),
         [this](const QDBusMessage &reply) {
             const QString adapter = firstPath(reply);
             if (adapter.isEmpty())
                 finish(StatusNfcUnavailable);
             else
                 listen(adapter);
         });
}

void NfcKey::cancel()
{
    end();
    m_request.reset();
    m_done = nullptr;
}

void NfcKey::listen(const QString &adapter)
{
    m_adapter = adapter;
    // Before the questions, so that no change falls in between.
    const bool listening
        = m_bus->connect(Service, adapter, AdapterInterface, QStringLiteral("TagsChanged"), this,
                         SLOT(onTagsChanged(QList<QDBusObjectPath>)))
        && m_bus->connect(Service, adapter, AdapterInterface, QStringLiteral("EnabledChanged"),
                          this, SLOT(onEnabledChanged(bool)));
    if (!listening) {
        finish(StatusNfcUnavailable);
        return;
    }
    call(adapter, AdapterInterface, QStringLiteral("GetEnabled"), QVariantList(),
         [this](const QDBusMessage &reply) {
             if (reply.type() != QDBusMessage::ReplyMessage
                 || reply.signature() != QLatin1String("b"))
                 finish(StatusNfcUnavailable);
             else if (!reply.arguments().first().toBool())
                 finish(StatusNfcOff);
             else
                 waitForTag();
         });
}

void NfcKey::waitForTag()
{
    keepSystemFromReading();
    // A key may already lie there.
    call(m_adapter, AdapterInterface, QStringLiteral("GetTags"), QVariantList(),
         [this](const QDBusMessage &reply) {
             const QString tag = firstPath(reply);
             if (m_tag.isEmpty() && !tag.isEmpty())
                 startContact(tag);
         });
}

// The system reads the NDEF record of each tag first, which takes time and
// opens the link on the key. Older services cannot turn that off.
void NfcKey::keepSystemFromReading()
{
    const auto parameters = std::make_shared<Parameters>(*m_bus, m_adapter);
    m_parameters = parameters;
    QVariantMap set;
    set.insert(QStringLiteral("T4_NDEF"), false);
    const QDBusMessage message = methodCall(m_adapter, AdapterInterface,
                                            QStringLiteral("RequestParams"), {set, false});
    // Outlives this object if need be and never times out: the reply, however
    // late, names what to release. It ends with the service or the bus.
    auto *watcher = new QDBusPendingCallWatcher(m_bus->asyncCall(message, NoTimeout));
    connect(watcher, &QDBusPendingCallWatcher::finished, watcher, [watcher, parameters] {
        const QDBusMessage reply = watcher->reply();
        if (reply.type() == QDBusMessage::ReplyMessage && reply.signature() == QLatin1String("u"))
            parameters->id = reply.arguments().first().toUInt();
        if (parameters->ended)
            parameters->release();
        watcher->deleteLater();
    });
}

void NfcKey::onTagsChanged(const QList<QDBusObjectPath> &tags)
{
    if (!m_request)
        return;
    if (m_tag.isEmpty()) {
        if (!tags.isEmpty() && tags.size() <= MaxObjects && isObjectPath(tags.first().path()))
            startContact(tags.first().path());
    } else if (!tags.contains(QDBusObjectPath(m_tag))) {
        finish(StatusKeyRemoved);
    }
}

void NfcKey::onEnabledChanged(bool enabled)
{
    if (m_request && !enabled)
        finish(StatusNfcOff);
}

void NfcKey::startContact(const QString &tag)
{
    m_tag = tag;
    m_timeout.start(ContactTimeoutMs);
    call(tag, TagInterface, QStringLiteral("GetInterfaces"), QVariantList(),
         [this, tag](const QDBusMessage &reply) {
             if (reply.type() != QDBusMessage::ReplyMessage
                 || reply.signature() != QLatin1String("as")) {
                 finish(StatusKeyRemoved);
                 return;
             }
             const QStringList interfaces = reply.arguments().first().toStringList();
             if (interfaces.size() > MaxInterfaces || !interfaces.contains(IsoDepInterface)) {
                 finish(StatusNotAKey);
                 return;
             }
             // Keeps other programs from talking to the key in between.
             m_acquired = true;
             call(tag, TagInterface, QStringLiteral("Acquire"), {true},
                  [this](const QDBusMessage &acquired) {
                      if (acquired.type() == QDBusMessage::ReplyMessage)
                          select(0);
                      else
                          finish(StatusKeyRemoved);
                  });
         });
}

void NfcKey::transmit(uchar instruction, uchar parameter, const QByteArray &data,
                      const std::function<void(const QByteArray &, int)> &reply)
{
    const uchar zero = 0;
    call(m_tag, IsoDepInterface, QStringLiteral("Transmit"),
         {QVariant::fromValue(zero), QVariant::fromValue(instruction),
          QVariant::fromValue(parameter), QVariant::fromValue(zero), data, 256u},
         [this, reply](const QDBusMessage &message) {
             if (message.type() != QDBusMessage::ReplyMessage
                 || message.signature() != QLatin1String("ayyy")) {
                 finish(StatusKeyRemoved);
                 return;
             }
             const QVariantList values = message.arguments();
             reply(values.at(0).toByteArray(),
                   values.at(1).value<uchar>() << 8 | values.at(2).value<uchar>());
         });
}

void NfcKey::select(size_t application)
{
    if (application == ApplicationCount) {
        finish(StatusNotAKey);
        return;
    }
    transmit(SelectInstruction, SelectByName, Applications[application].name,
             [this, application](const QByteArray &answered, int status) {
                 if (!answersChallenges(Applications[application], answered, status)) {
                     select(application + 1);
                     return;
                 }
                 const int run = m_run;
                 emit contactStarted();
                 if (run == m_run)
                     answer(0);
             });
}

void NfcKey::answer(size_t index)
{
    if (index == sv_key_request_length(m_request.get())) {
        finish(SV_OK);
        return;
    }
    QByteArray challenge(SV_KEY_CHALLENGE_LENGTH, '\0');
    const int status = sv_key_request_challenge(m_request.get(), index,
                                                reinterpret_cast<uint8_t *>(challenge.data()));
    if (status != SV_OK) {
        finish(status);
        return;
    }
    transmit(ChallengeInstruction, m_slot == 1 ? HmacSlot1 : HmacSlot2, challenge,
             [this, index](const QByteArray &answered, int statusWord) {
                 if (statusWord != StatusWordOk || answered.size() != SV_KEY_RESPONSE_LENGTH) {
                     // A slot that answered once is set up.
                     finish(index == 0 ? StatusSlotEmpty : StatusKeyRemoved);
                     return;
                 }
                 const int taken = sv_key_request_answer(m_request.get(), index,
                                                         bytePointer(answered));
                 if (taken == SV_OK)
                     answer(index + 1);
                 else
                     finish(taken);
             });
}

void NfcKey::call(const QString &path, const QString &interface, const QString &method,
                  const QVariantList &arguments, const Reply &reply)
{
    auto *watcher = new QDBusPendingCallWatcher(
        m_bus->asyncCall(methodCall(path, interface, method, arguments), CallTimeoutMs), this);
    const int run = m_run;
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, watcher, reply, run] {
        watcher->deleteLater();
        const QDBusMessage message = watcher->reply();
        if (run == m_run)
            reply(message);
        // Also the answer to a wait that ended.
        wipeAnswer(message);
    });
}

void NfcKey::send(const QString &path, const QString &interface, const QString &method)
{
    m_bus->send(methodCall(path, interface, method));
}

void NfcKey::finish(int status)
{
    end();
    CoreKeyRequest request = std::move(m_request);
    if (status != SV_OK)
        request.reset();
    const Done done = std::move(m_done);
    m_done = nullptr;
    if (done)
        done(status, std::move(request));
}

void NfcKey::end()
{
    ++m_run;
    m_timeout.stop();
    if (!m_bus)
        return;
    // Also cancels an Acquire that still waits.
    if (m_acquired)
        send(m_tag, TagInterface, QStringLiteral("Release"));
    if (m_parameters)
        m_parameters->release();
    if (!m_adapter.isEmpty()) {
        m_bus->disconnect(Service, m_adapter, AdapterInterface, QStringLiteral("TagsChanged"),
                          this, SLOT(onTagsChanged(QList<QDBusObjectPath>)));
        m_bus->disconnect(Service, m_adapter, AdapterInterface, QStringLiteral("EnabledChanged"),
                          this, SLOT(onEnabledChanged(bool)));
    }
    m_acquired = false;
    m_parameters.reset();
    m_adapter.clear();
    m_tag.clear();
    m_bus.reset();
}
