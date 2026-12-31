#include "keycontact.h"

#include <QCoreApplication>
#include <QEvent>
#include <QThreadPool>

#include "vaulttasks.h"

namespace {

const int MaxTries = 5;

} // namespace

KeyContact::KeyContact(const NfcKey::Access &access, QObject *parent)
    : QObject(parent)
    , m_key(access)
{
    connect(&m_key, &NfcKey::contactStarted, this, [this] { setState(Reading, false); });
}

KeyContact::~KeyContact()
{
    cancel();
    // Frees a request that a task still hands over.
    QThreadPool::globalInstance()->waitForDone();
    QCoreApplication::sendPostedEvents(this, QEvent::MetaCall);
}

KeyContact::State KeyContact::state() const
{
    return m_state;
}

bool KeyContact::interrupted() const
{
    return m_interrupted;
}

void KeyContact::start(const Target &target, const Done &done)
{
    cancel();
    m_target = target;
    m_done = done;
    m_tries = 0;
    prepare();
    setState(Waiting, false);
}

void KeyContact::cancel()
{
    ++m_run;
    m_key.cancel();
    m_target = Target();
    m_done = nullptr;
    setState(Idle, false);
}

void KeyContact::prepare()
{
    ++m_tries;
    QThreadPool::globalInstance()->start(
        new KeyRequestTask(this, ++m_run, m_target.path, m_target.data,
                           m_target.forSave));
}

void KeyContact::onRequestReady(int run, int status, qulonglong handle, const QByteArray &data)
{
    CoreKeyRequest request(reinterpret_cast<SvKeyRequest *>(handle));
    if (run != m_run)
        return;
    if (status != SV_OK) {
        finish(status, nullptr);
        return;
    }
    m_target.data = data;
    m_key.ask(std::move(request), m_target.slot,
              [this](int answered, CoreKeyRequest answers) {
                  onAnswered(answered, std::move(answers));
              });
}

void KeyContact::onAnswered(int status, CoreKeyRequest request)
{
    if (status == StatusKeyRemoved && m_tries < MaxTries) {
        prepare();
        setState(Waiting, true);
        return;
    }
    finish(status, std::move(request));
}

void KeyContact::finish(int status, CoreKeyRequest request)
{
    const Done done = m_done;
    const QByteArray data = m_target.data;
    cancel();
    if (done)
        done(status, std::move(request), data);
}

void KeyContact::setState(State state, bool interrupted)
{
    if (m_state == state && m_interrupted == interrupted)
        return;
    m_state = state;
    m_interrupted = interrupted;
    emit changed();
}
