import QtQuick 2.0
import Sailfish.Silica 1.0
import harbour.sailvault 1.0

// The databases SailVault stores; choosing one makes it the database the
// unlock page opens.
Page {
    id: page

    function saveCopy(name) {
        var dialog = pageStack.push(Qt.resolvedUrl("SaveCopyDialog.qml"), { "name": name })
        dialog.accepted.connect(function() {
            switch (databases.saveCopy(name, dialog.location, dialog.fileName, dialog.withKeyFile)) {
            case Databases.CopySaved:
                Notices.show(dialog.location === Databases.Downloads ? qsTr("Copy saved in Downloads")
                                                                     : qsTr("Copy saved in Documents"),
                             Notice.Short)
                break
            case Databases.CopyExists:
                Notices.show(qsTr("A file with this name already exists"), Notice.Short)
                break
            default:
                Notices.show(qsTr("The copy could not be saved"), Notice.Short)
            }
        })
    }

    // A page-level remorse: the list reloads after the deletion, which would
    // destroy a remorse shown inside the deleted item's delegate.
    function removeDatabase(name) {
        remorse.execute(qsTr("Deleting database and backups"), function() {
            if (!vault.removeDatabase(name))
                Notices.show(qsTr("The database could not be deleted completely"), Notice.Short)
            listView.model = databases.names()
        })
    }

    function restoreVersion(name, replaced) {
        var dialog = pageStack.push(Qt.resolvedUrl("RestoreDialog.qml"),
                                    { "name": name, "replaced": replaced })
        dialog.accepted.connect(function() {
            remorse.execute(replaced ? qsTr("Bringing back the replaced version")
                                     : qsTr("Restoring the last opened version"), function() {
                var restored = replaced ? vault.restoreReplacedVersion(name)
                                        : vault.restoreOpenedVersion(name)
                Notices.show(!restored ? qsTr("The version could not be restored")
                             : replaced ? qsTr("Replaced version is back")
                                        : qsTr("Last opened version restored"), Notice.Long)
                listView.model = databases.names()
            })
        })
    }

    allowedOrientations: Orientation.All

    RemorsePopup {
        id: remorse
    }

    SilicaListView {
        id: listView

        anchors.fill: parent
        model: databases.names()

        header: PageHeader {
            title: qsTr("Databases")
        }

        delegate: ListItem {
            id: item

            Label {
                x: Theme.horizontalPageMargin
                width: parent.width - 2 * Theme.horizontalPageMargin
                anchors.verticalCenter: parent.verticalCenter
                text: modelData
                textFormat: Text.PlainText
                truncationMode: TruncationMode.Fade
                color: item.highlighted || modelData === vault.databaseName ? Theme.highlightColor
                                                                            : Theme.primaryColor
            }

            onClicked: {
                vault.databaseName = modelData
                pageStack.pop()
            }

            // Created when it opens: finding out what it offers looks at files.
            menu: Component {
                ContextMenu {
                    MenuItem {
                        text: qsTr("Save copy")
                        onClicked: page.saveCopy(modelData)
                    }
                    MenuItem {
                        text: qsTr("Hardware key")
                        onClicked: pageStack.push(Qt.resolvedUrl("HardwareKeyDialog.qml"),
                                                  { "name": modelData })
                    }
                    MenuItem {
                        text: qsTr("Restore last opened version")
                        visible: databases.hasOpenedVersion(modelData)
                        onClicked: page.restoreVersion(modelData, false)
                    }
                    MenuItem {
                        text: qsTr("Bring back replaced version")
                        visible: databases.hasReplacedVersion(modelData)
                        onClicked: page.restoreVersion(modelData, true)
                    }
                    MenuItem {
                        text: qsTr("Delete")
                        onClicked: page.removeDatabase(modelData)
                    }
                }
            }
        }

        ViewPlaceholder {
            enabled: listView.count === 0
            text: qsTr("No databases")
        }

        VerticalScrollDecorator { }
    }
}
