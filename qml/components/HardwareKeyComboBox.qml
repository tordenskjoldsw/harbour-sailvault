import QtQuick 2.0
import Sailfish.Silica 1.0

// The slot of the hardware key that opens a database, 0 for none.
ComboBox {
    readonly property int slot: [0, 2, 1][currentIndex]

    function select(slot) {
        currentIndex = Math.max(0, [0, 2, 1].indexOf(slot))
    }

    label: qsTr("Hardware key")
    description: qsTr("A key with challenge-response, such as a YubiKey, held to the phone over NFC")
    menu: ContextMenu {
        MenuItem { text: qsTr("None") }
        MenuItem { text: qsTr("Slot 2") }
        MenuItem { text: qsTr("Slot 1") }
    }
}
