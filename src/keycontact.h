#ifndef KEYCONTACT_H
#define KEYCONTACT_H

#include <QByteArray>
#include <QObject>
#include <QString>

#include <functional>

#include "nfckey.h"

// One contact with the hardware key, from the file it is for to the answered
// request. A key that was moved away too early gets a new request and
// another try, or a slip would cost typing the master password again.
class KeyContact : public QObject
{
    Q_OBJECT

public:
    enum State {
        Idle,
        // For a key to be held to the phone.
        Waiting,
        // The key answers and must stay.
        Reading
    };

    // What the contact is for: a file at path, or one already read in data,
    // or neither, and a save that follows.
    struct Target {
        QString path;
        QByteArray data;
        int slot;
        bool forSave;
    };
    // status is SV_OK with the answered request and the content of the file
    // it was made for, or says what went wrong.
    using Done = std::function<void(int status, CoreKeyRequest request, const QByteArray &data)>;

    explicit KeyContact(const NfcKey::Access &access, QObject *parent = nullptr);
    ~KeyContact() override;

    State state() const;
    // The last try failed because the key was moved away too early.
    bool interrupted() const;
    // Ends an earlier contact.
    void start(const Target &target, const Done &done);
    // Ends the contact without calling done.
    void cancel();

signals:
    void changed();

private slots:
    void onRequestReady(int run, int status, qulonglong handle, const QByteArray &data);

private:
    void prepare();
    void onAnswered(int status, CoreKeyRequest request);
    void finish(int status, CoreKeyRequest request);
    void setState(State state, bool interrupted);

    NfcKey m_key;
    State m_state = Idle;
    bool m_interrupted = false;
    // Bumped when a contact ends, so a request made for it is dropped.
    int m_run = 0;
    int m_tries = 0;
    Target m_target;
    Done m_done;
};

#endif // KEYCONTACT_H
