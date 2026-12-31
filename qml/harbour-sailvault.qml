import QtQuick 2.0
import Sailfish.Silica 1.0
import harbour.sailvault 1.0
import "pages"

ApplicationWindow {
    id: window

    // A notice would expire while the app is in the background, so the
    // unlock page shows the reason until the next unlock.
    property bool lockedAutomatically: false
    property Item keyPage

    // Waits for a page change and for the page of an earlier prompt to go.
    function askForKey() {
        if (vault.keyPrompt !== Vault.NoKeyPrompt && !keyPage && !pageStack.busy)
            keyPage = pageStack.push(Qt.resolvedUrl("pages/HardwareKeyPage.qml"))
    }

    onKeyPageChanged: askForKey()

    // A page that changed something often closes itself next; the prompt would
    // get in its way.
    Timer {
        id: askTimer

        interval: 0
        onTriggered: window.askForKey()
    }

    // Silica labels default to Text.AutoText, so markup in an entry title or
    // a file name would render inside headers, buttons and notices. The
    // property is Silica-internal; setting it only when it exists keeps the
    // app loading if a later Silica drops it. App labels set PlainText
    // themselves.
    Component.onCompleted: {
        if (window.hasOwnProperty("_defaultLabelFormat"))
            window._defaultLabelFormat = Text.PlainText
    }

    initialPage: Component { UnlockPage { } }
    cover: Qt.resolvedUrl("cover/CoverPage.qml")
    allowedOrientations: defaultAllowedOrientations

    Connections {
        target: pageStack
        onBusyChanged: window.askForKey()
    }

    Connections {
        target: vault
        onKeyPromptChanged: {
            askTimer.start()
            // The cover asked to lock, and the user has to decide.
            if (vault.keyPrompt === Vault.KeyToLock)
                window.activate()
        }
        onStateChanged: {
            if (vault.state === Vault.Unlocked)
                window.lockedAutomatically = false
            if (vault.state === Vault.Locked && pageStack.depth > 1) {
                pageStack.pop(pageStack.find(function(page) { return page.isUnlockPage === true }),
                              PageStackAction.Immediate)
            }
        }
        onLockedAutomatically: window.lockedAutomatically = true
        // The notice belongs to the database that locked.
        onDatabaseNameChanged: window.lockedAutomatically = false
        onSaveFailed: {
            Notices.show(vault.error === Vault.KeyNeeded
                         ? qsTr("Not saved yet: the hardware key is needed")
                         : vault.error === Vault.FileUnwritable
                         ? qsTr("The database file could not be written")
                         : qsTr("The database could not be saved"), Notice.Long)
        }
        onChangeFailed: Notices.show(qsTr("A change could not be made"), Notice.Long)
        onSavedOverChangedFile: {
            Notices.show(qsTr("Another program had changed the database file. Its version is kept in the backups."),
                         Notice.Long)
        }
    }
}
