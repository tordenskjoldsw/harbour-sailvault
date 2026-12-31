#include "quickunlock.h"

#include <QGuiApplication>

#include "boottime.h"

namespace {

// Qt timers stop while the phone sleeps, so the deadline is checked at least
// this often. It bounds how long a ticket outlives its deadline after the
// phone wakes up; using it checks the deadline anyway.
const long long WatchdogIntervalMs = 60 * 1000;

} // namespace

QuickUnlock::QuickUnlock(QObject *parent)
    : QObject(parent)
{
    m_watchdog.setSingleShot(true);
    connect(&m_watchdog, &QTimer::timeout, this, &QuickUnlock::enforceDeadline);
    connect(qApp, &QGuiApplication::applicationStateChanged, this,
            [this](Qt::ApplicationState state) {
                if (state == Qt::ApplicationActive)
                    enforceDeadline();
            });
}

bool QuickUnlock::ready() const
{
    return m_ticket && bootTimeMs() < m_deadlineMs;
}

bool QuickUnlock::usesHardwareKey() const
{
    return sv_ticket_uses_hardware_key(m_ticket.get());
}

void QuickUnlock::hold(CoreTicket ticket, long long deadlineMs)
{
    m_ticket = std::move(ticket);
    m_deadlineMs = deadlineMs;
    enforceDeadline();
    emit readyChanged();
}

CoreTicket QuickUnlock::take()
{
    enforceDeadline();
    CoreTicket ticket = std::move(m_ticket);
    clear();
    return ticket;
}

void QuickUnlock::clear()
{
    m_ticket.reset();
    m_watchdog.stop();
    emit readyChanged();
}

void QuickUnlock::enforceDeadline()
{
    if (!m_ticket)
        return;
    const long long remaining = m_deadlineMs - bootTimeMs();
    if (remaining <= 0)
        clear();
    else
        m_watchdog.start(static_cast<int>(qMin(remaining, WatchdogIntervalMs)));
}
