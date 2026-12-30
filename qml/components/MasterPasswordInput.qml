import QtQuick 2.0
import Sailfish.Silica 1.0

// Asks for the master password of the open database again.
PasswordInput {
    readonly property bool correct: vault.isMasterPassword(text)

    label: qsTr("Master password")
    // Not while it is still being typed.
    errorText: text.length > 0 && !correct && !activeFocus ? qsTr("Wrong master password") : ""
}
