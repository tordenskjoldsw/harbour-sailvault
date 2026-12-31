import QtQuick 2.0
import Sailfish.Silica 1.0
import "../components"

// Asks for the master password before the quick unlock gets a longer limit.
Dialog {
    id: dialog

    property alias password: passwordField.text

    canAccept: passwordField.correct && !vault.busy
    allowedOrientations: Orientation.All

    Column {
        width: parent.width

        DialogHeader {
            title: qsTr("Longer time limit")
            acceptText: qsTr("Save")
        }

        MasterPasswordInput {
            id: passwordField

            EnterKey.enabled: dialog.canAccept
            EnterKey.onClicked: dialog.accept()
        }
    }
}
