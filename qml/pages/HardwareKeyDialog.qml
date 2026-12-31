import QtQuick 2.0
import Sailfish.Silica 1.0
import "../components"

// Sets which slot of a hardware key opens a stored database. Only this phone
// remembers it; the file stays as it is.
Dialog {
    property string name

    allowedOrientations: Orientation.All

    onAccepted: {
        if (!vault.setHardwareKeySlot(name, keyBox.slot))
            Notices.show(qsTr("The setting could not be saved"), Notice.Long)
    }
    Component.onCompleted: keyBox.select(databases.hardwareKeySlot(name))

    SilicaFlickable {
        anchors.fill: parent
        contentHeight: column.height + Theme.paddingLarge

        Column {
            id: column

            width: parent.width
            spacing: Theme.paddingMedium

            DialogHeader {
                title: name
                acceptText: qsTr("Save")
            }

            HardwareKeyComboBox {
                id: keyBox
            }

            Paragraph {
                font.pixelSize: Theme.fontSizeSmall
                color: Theme.secondaryHighlightColor
                text: qsTr("Choose what the database was set up with in KeePassXC. This does not add a hardware key to the database or remove one.")
            }
        }
    }
}
