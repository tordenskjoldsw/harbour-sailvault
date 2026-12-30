import QtQuick 2.0
import Sailfish.Silica 1.0
import "../components"

// Asks for a new PIN. The caller sets it from these properties when
// accepted.
Dialog {
    id: dialog

    property alias pin: pinField.text
    property alias password: passwordField.text
    readonly property bool acceptablePin: vault.isAcceptablePin(pin)

    canAccept: passwordField.correct && acceptablePin && repeatField.text === pin
    allowedOrientations: Orientation.All

    SilicaFlickable {
        anchors.fill: parent
        contentHeight: column.height + Theme.paddingLarge

        Column {
            id: column

            width: parent.width

            DialogHeader {
                title: qsTr("Set PIN")
                acceptText: qsTr("Save")
            }

            MasterPasswordInput {
                id: passwordField

                EnterKey.iconSource: "image://theme/icon-m-enter-next"
                EnterKey.onClicked: pinField.focus = true
            }

            PinInput {
                id: pinField

                label: qsTr("PIN")
                errorText: text.length === 0 || dialog.acceptablePin ? ""
                         : text.length < 6 ? qsTr("At least 6 digits")
                         : qsTr("Only digits, and no pattern such as 123456 or 121212")
                EnterKey.iconSource: "image://theme/icon-m-enter-next"
                EnterKey.onClicked: repeatField.focus = true
            }

            PinInput {
                id: repeatField

                label: qsTr("Repeat PIN")
                errorText: text.length > 0 && text !== pinField.text ? qsTr("The PINs differ") : ""
                EnterKey.enabled: dialog.canAccept
                EnterKey.onClicked: dialog.accept()
            }

            Paragraph {
                font.pixelSize: Theme.fontSizeSmall
                color: Theme.secondaryHighlightColor
                text: qsTr("Choose a PIN you use nowhere else, and not the code that unlocks your phone. It is stored in the database in a form from which anyone with a copy and its master password can find it out.")
            }
        }
    }
}
