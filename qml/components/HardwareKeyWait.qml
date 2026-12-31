import QtQuick 2.0
import Sailfish.Silica 1.0
import harbour.sailvault 1.0

// Shows that the phone waits for the hardware key, or why the last try
// failed.
Column {
    id: root

    property string text: qsTr("Hold your hardware key to the back of the phone")
    property string cancelText: qsTr("Cancel")
    property int slot
    readonly property bool waiting: vault.keyState !== Vault.KeyIdle
    readonly property bool failed: !waiting && vault.keyProblem !== Vault.NoError

    signal cancelled

    width: parent.width
    spacing: Theme.paddingLarge

    HardwareKeyText {
        id: keyText
    }

    BusyIndicator {
        anchors.horizontalCenter: parent.horizontalCenter
        size: BusyIndicatorSize.Large
        running: root.waiting
        visible: running
    }

    Paragraph {
        visible: !root.failed
        horizontalAlignment: Text.AlignHCenter
        font.pixelSize: Theme.fontSizeLarge
        color: Theme.highlightColor
        text: vault.keyState === Vault.KeyReading ? qsTr("Keep holding the key") : root.text
    }

    Paragraph {
        visible: text.length > 0
        horizontalAlignment: Text.AlignHCenter
        color: Theme.errorColor
        text: keyText.problem(vault.keyProblem, root.slot)
    }

    Button {
        anchors.horizontalCenter: parent.horizontalCenter
        visible: root.failed && vault.keyProblem !== Vault.Kdbx3HardwareKey
        text: qsTr("Try again")
        onClicked: vault.waitForKey()
    }

    Button {
        anchors.horizontalCenter: parent.horizontalCenter
        text: root.cancelText
        onClicked: root.cancelled()
    }
}
