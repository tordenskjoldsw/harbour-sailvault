import QtQuick 2.0
import Sailfish.Silica 1.0
import harbour.sailvault 1.0
import "../components"

// The entries left out of the password report, to take them in again.
Page {
    id: page

    property var entries: []

    function include(entry) {
        if (!vault.setExcludedFromReports(entry.id, false))
            Notices.show(qsTr("The entry could not be changed"), Notice.Short)
        else
            entries = entries.filter(function (other) { return other.id !== entry.id })
    }

    allowedOrientations: Orientation.All

    Connections {
        target: vault
        onStateChanged: {
            if (vault.state !== Vault.Unlocked)
                page.entries = []
        }
    }

    SilicaListView {
        id: listView

        anchors.fill: parent
        model: page.entries

        PullDownMenu {
            MenuItem {
                text: qsTr("Lock")
                onClicked: vault.requestLock()
            }
        }

        header: Column {
            width: listView.width

            PageHeader {
                title: qsTr("Excluded entries")
            }

            Paragraph {
                font.pixelSize: Theme.fontSizeSmall
                color: Theme.secondaryHighlightColor
                text: qsTr("These entries are left out of the password report, here and in KeePassXC. Press and hold an entry to include it again.")
            }

            Item {
                width: 1
                height: Theme.paddingLarge
            }
        }

        delegate: ListItem {
            id: item

            contentHeight: Theme.itemSizeMedium
            onClicked: pageStack.push(Qt.resolvedUrl("EntryPage.qml"),
                                      { "entryId": modelData.id, "entryTitle": modelData.title })
            menu: Component {
                ContextMenu {
                    MenuItem {
                        text: qsTr("Include in report")
                        enabled: !vault.busy
                        onClicked: page.include(modelData)
                    }
                }
            }

            TwoLineLabel {
                anchors.fill: parent
                highlighted: item.highlighted
                iconSource: "image://theme/icon-m-keys"
                title: modelData.title.length > 0 ? modelData.title : qsTr("(no title)")
                description: modelData.userName
            }
        }

        ViewPlaceholder {
            enabled: page.entries.length === 0
            text: qsTr("No excluded entries")
        }

        VerticalScrollDecorator {}
    }
}
