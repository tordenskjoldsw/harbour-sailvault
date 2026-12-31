import QtQuick 2.0
import Sailfish.Silica 1.0
import harbour.sailvault 1.0
import "../components"

// Asks for the hardware key while the database is unlocked, for what
// vault.keyPrompt says. NFC is used only while this page is in front; leaving
// it gives up.
Page {
    id: page

    readonly property bool shown: status === PageStatus.Active
                                  && Qt.application.state === Qt.ApplicationActive
    property bool over
    // Not a binding, so that the text stays while the page goes away.
    property int prompt
    readonly property bool locks: prompt === Vault.KeyToLock

    function promptText() {
        switch (prompt) {
        case Vault.KeyToSave:
            return qsTr("Hold your hardware key to the back of the phone to save the change")
        case Vault.KeyToLock:
            return qsTr("There are changes that are not saved. Hold your hardware key to the back of the phone to save them and lock the database")
        case Vault.KeyToSync:
            return qsTr("The copy on Nextcloud was changed on another device. Hold your hardware key to the back of the phone to merge it")
        default:
            return qsTr("Hold your hardware key to the back of the phone to merge the file")
        }
    }

    function giveUp() {
        if (over)
            return
        over = true
        vault.cancelKey()
    }

    function close() {
        over = true
        if (pageStack.currentPage !== page)
            return
        pageStack.completeAnimation()
        // The unlock page would lock the database that stays open.
        if (locks && vault.dirty && !vault.locking && vault.state === Vault.Unlocked
                && pageStack.previousPage(page).isUnlockPage === true)
            pageStack.replace(Qt.resolvedUrl("EntryListPage.qml"),
                              { "groupId": "", "groupName": "SailVault" })
        else
            pageStack.pop()
    }

    allowedOrientations: Orientation.All
    // Going back does not say what becomes of the changes; the buttons do.
    backNavigation: !locks

    Component.onCompleted: prompt = vault.keyPrompt
    onShownChanged: {
        if (over)
            return
        // The problem of a try before this page is shown first.
        if (shown && vault.keyProblem === Vault.NoError)
            vault.waitForKey()
        else if (!shown)
            vault.pauseWaitingForKey()
    }
    onStatusChanged: {
        if (status === PageStatus.Inactive)
            giveUp()
    }
    Component.onDestruction: giveUp()

    Connections {
        target: vault
        onKeyPromptChanged: {
            if (vault.keyPrompt === Vault.NoKeyPrompt)
                page.close()
            else if (!page.over)
                page.prompt = vault.keyPrompt
        }
    }

    SilicaFlickable {
        anchors.fill: parent
        contentHeight: column.height + Theme.paddingLarge

        Column {
            id: column

            width: parent.width
            spacing: Theme.paddingLarge

            PageHeader {
                title: page.locks ? qsTr("Not saved") : qsTr("Hardware key")
            }

            HardwareKeyWait {
                text: page.promptText()
                slot: databases.hardwareKeySlot(vault.databaseName)
                cancelText: page.locks ? qsTr("Keep the database open")
                          : page.prompt === Vault.KeyToSave ? qsTr("Not now") : qsTr("Cancel")
                onCancelled: vault.cancelKey()
            }

            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                visible: page.locks
                text: qsTr("Discard changes and lock")
                onClicked: vault.discardAndLock()
            }

            Paragraph {
                visible: page.prompt === Vault.KeyToSave || page.locks
                horizontalAlignment: Text.AlignHCenter
                font.pixelSize: Theme.fontSizeSmall
                color: Theme.secondaryHighlightColor
                text: page.locks
                      ? qsTr("Discarded changes cannot be brought back.")
                      : qsTr("With \"Not now\" your changes are collected, and you are not asked again until you select \"Save\" in the pulley menu of the list. Until then they are only in memory: when the database locks by itself or the app closes, they are lost.")
            }
        }
    }
}
