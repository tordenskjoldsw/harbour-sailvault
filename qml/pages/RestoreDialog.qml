import QtQuick 2.0
import Sailfish.Silica 1.0
import "../components"

// Says what restoring the last opened version of a stored database loses, or
// bringing back the version that such a restore replaced, before the caller
// does it.
Dialog {
    property string name
    property bool replaced

    allowedOrientations: Orientation.All

    SilicaFlickable {
        anchors.fill: parent
        contentHeight: column.height + Theme.paddingLarge

        Column {
            id: column

            width: parent.width
            spacing: Theme.paddingLarge

            DialogHeader {
                title: name
                acceptText: replaced ? qsTr("Bring back") : qsTr("Restore")
            }

            Paragraph {
                text: replaced
                      ? qsTr("The last restore replaced a version of this database, and SailVault kept it. It becomes the database again.")
                      : qsTr("SailVault keeps the version of a database that was unlocked last before it was saved. Restore it only if the present version does not open although the password, the key file and the hardware key are right.")
            }

            Paragraph {
                color: Theme.errorColor
                text: replaced
                      ? qsTr("Every change saved after the restore is missing in it.")
                      : qsTr("Every change saved after that unlock is missing in the restored version.")
            }

            Paragraph {
                text: replaced
                      ? qsTr("The present version is kept in its place, so you can change back in the same way.")
                      : qsTr("The present version is kept: \"Bring back replaced version\" in the menu of the database list undoes the restore. Only one such version is kept; the next restore replaces it.")
            }

            Paragraph {
                font.pixelSize: Theme.fontSizeSmall
                color: Theme.secondaryHighlightColor
                text: qsTr("If the database is synced, the next sync merges the copy on Nextcloud, if it opens.")
            }
        }
    }
}
