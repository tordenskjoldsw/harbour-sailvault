#ifndef QUICKUNLOCK_H
#define QUICKUNLOCK_H

#include <QObject>
#include <QTimer>

#include "corebridge.h"

// Keeps the ticket that reopens a locked database with its PIN, in RAM only
// and until a deadline on CLOCK_BOOTTIME. Taking the ticket ends it, so a
// PIN gets one attempt.
class QuickUnlock : public QObject
{
    Q_OBJECT

public:
    explicit QuickUnlock(QObject *parent = nullptr);

    // Whether a ticket is held whose deadline has not passed.
    bool ready() const;
    // Whether the ticket needs the hardware key besides the PIN.
    bool usesHardwareKey() const;
    void hold(CoreTicket ticket, long long deadlineMs);
    // Null when none is held or its deadline has passed.
    CoreTicket take();
    void clear();

signals:
    void readyChanged();

private:
    void enforceDeadline();

    CoreTicket m_ticket;
    long long m_deadlineMs = 0;
    QTimer m_watchdog;
};

#endif // QUICKUNLOCK_H
