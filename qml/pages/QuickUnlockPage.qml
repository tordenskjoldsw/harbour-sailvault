import QtQuick 2.0
import Sailfish.Silica 1.0
import "../components"

Page {
    id: page

    readonly property bool pinSet: vault.quickUnlockHours > 0
    readonly property bool idle: !vault.saving && !vault.merging
                                 && !vault.loadingQuickUnlock
                                 && !vault.reporting
    property bool turningOff

    function turnOff() {
        turningOff = vault.disableQuickUnlock()
        if (!turningOff)
            showStillOn()
    }

    function showStillOn() {
        Notices.show(qsTr("This is not saved yet. Until it is, the PIN applies again after the next unlock with the master password."),
                     Notice.Long)
    }

    function choosePin() {
        var dialog = pageStack.push(Qt.resolvedUrl("PinDialog.qml"))
        dialog.accepted.connect(function() {
            if (!vault.setPin(dialog.pin, page.pinSet ? vault.quickUnlockHours : 6, dialog.password))
                showPinFailed()
        })
    }

    function showPinFailed() {
        Notices.show(qsTr("The PIN could not be set"), Notice.Long)
    }

    function storeLimit(hours, password) {
        if (!vault.setQuickUnlockHours(hours, password)) {
            showLimit()
            Notices.show(qsTr("The time limit could not be changed"), Notice.Long)
        }
    }

    function setLimit(hours) {
        if (hours < vault.quickUnlockHours) {
            storeLimit(hours, "")
        } else if (hours > vault.quickUnlockHours) {
            var dialog = pageStack.push(Qt.resolvedUrl("ConfirmPasswordDialog.qml"))
            dialog.accepted.connect(function() {
                storeLimit(hours, dialog.password)
            })
        }
    }

    function showLimit() {
        limitBox.currentIndex = Math.max(0, [1, 3, 6, 12].indexOf(vault.quickUnlockHours))
    }

    allowedOrientations: Orientation.All
    // Also after a dialog that was cancelled.
    onStatusChanged: {
        if (status === PageStatus.Active)
            showLimit()
    }
    Component.onCompleted: showLimit()

    Connections {
        target: vault
        onQuickUnlockChanged: page.showLimit()
        onSetPinFailed: page.showPinFailed()
        onSaved: page.turningOff = false
        onSaveFailed: {
            if (page.turningOff)
                page.showStillOn()
            page.turningOff = false
        }
    }

    SilicaFlickable {
        anchors.fill: parent
        contentHeight: column.height + Theme.paddingLarge

        Column {
            id: column

            width: parent.width

            PageHeader {
                title: qsTr("Quick unlock")
            }

            TextSwitch {
                automaticCheck: false
                checked: page.pinSet
                busy: vault.saving || vault.loadingQuickUnlock
                enabled: page.idle
                text: qsTr("Unlock with a PIN")
                description: qsTr("Reopens this database after it locked. A wrong PIN, the time limit or closing the app asks for the master password.")
                onClicked: {
                    if (page.pinSet)
                        page.turnOff()
                    else
                        page.choosePin()
                }
            }

            ComboBox {
                id: limitBox

                visible: page.pinSet
                enabled: page.idle
                label: qsTr("Master password again after")
                description: qsTr("Counted from the last time you entered it")
                menu: ContextMenu {
                    MenuItem {
                        text: qsTr("1 hour")
                        onClicked: page.setLimit(1)
                    }
                    MenuItem {
                        text: qsTr("3 hours")
                        onClicked: page.setLimit(3)
                    }
                    MenuItem {
                        text: qsTr("6 hours")
                        onClicked: page.setLimit(6)
                    }
                    MenuItem {
                        text: qsTr("12 hours")
                        onClicked: page.setLimit(12)
                    }
                }
            }

            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                visible: page.pinSet
                enabled: page.idle
                text: qsTr("Change PIN")
                onClicked: page.choosePin()
            }

            Item {
                width: 1
                height: Theme.paddingLarge
            }

            Paragraph {
                font.pixelSize: Theme.fontSizeSmall
                color: Theme.secondaryHighlightColor
                text: qsTr("This is less secure than the master password alone: until the time limit, the encrypted key of the database stays in memory, and anyone who knows the PIN and holds your phone can open the database. To require the master password at once, close the app.")
            }
        }
    }
}
