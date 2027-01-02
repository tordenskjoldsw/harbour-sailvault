import QtQuick 2.0
import Sailfish.Silica 1.0
import Sailfish.Pickers 1.0
import harbour.sailvault 1.0
import "../components"

// Merges the copy of the database at path, such as the file from the
// computer, into the open database and offers to delete the file once the
// result is saved.
Page {
    id: page

    property string path
    readonly property bool merging: vault.merging || vault.keyPrompt !== Vault.NoKeyPrompt || waiting
    // The merge starts once the vault is free, such as after a sync.
    property bool waiting: true
    property bool needsPassword
    property bool triedPassword
    // A KDBX file does not say whether a key file opens it, so the choice
    // is offered: the stored one of this database by default, if it has one.
    property bool useStoredKeyFile: databases.hasKeyFile(vault.databaseName)
    property string keyFilePath
    readonly property bool hasKeyFile: useStoredKeyFile || keyFilePath.length > 0
    readonly property bool canTry: passwordField.text.length > 0 || hasKeyFile || keyBox.slot > 0
    property bool finished
    property string resultText
    property string errorText

    function fileName(path) {
        return path.substring(path.lastIndexOf("/") + 1)
    }

    function failureText(error) {
        switch (error) {
        case Vault.NotKdbx: return qsTr("This file is not a KeePass database")
        case Vault.UnsupportedFormat: return qsTr("This database uses an unsupported format")
        case Vault.InvalidKeyFile: return qsTr("The key file of this database does not open the file")
        case Vault.KeyFileTooLarge: return qsTr("The key file is larger than %1 MB").arg(vault.maxKeyFileMegabytes)
        case Vault.TooLarge: return qsTr("The file or its settings exceed the supported limits")
        case Vault.FileUnreadable: return qsTr("The file cannot be read")
        case Vault.KeyNeeded: return qsTr("Not merged: the hardware key is needed")
        default: return qsTr("The file is damaged")
        }
    }

    function summary(added, modified, moved, deleted) {
        if (added + modified + moved + deleted === 0)
            return qsTr("The database already has every change from this file.")
        // No translations exist yet, so counts go after a label instead of
        // into %n plurals.
        var lines = []
        if (added > 0)
            lines.push(qsTr("Added: %1").arg(added))
        if (modified > 0)
            lines.push(qsTr("Changed: %1").arg(modified))
        if (moved > 0)
            lines.push(qsTr("Moved: %1").arg(moved))
        if (deleted > 0)
            lines.push(qsTr("Deleted: %1").arg(deleted))
        return lines.join("\n")
    }

    function start() {
        if (waiting && !vault.busy)
            waiting = !vault.mergeFile(path)
    }

    function mergeWithPassword() {
        if (canTry && !vault.busy) {
            needsPassword = false
            triedPassword = true
            vault.mergeFileWith(path, passwordField.text, keyFilePath, useStoredKeyFile, keyBox.slot)
            passwordField.text = ""
        }
    }

    allowedOrientations: Orientation.All
    backNavigation: !merging

    Component.onCompleted: {
        keyBox.select(databases.hardwareKeySlot(vault.databaseName))
        start()
    }

    RemorsePopup {
        id: remorse
    }

    Component {
        id: keyFilePicker

        FilePickerPage {
            onSelectedContentPropertiesChanged: {
                page.keyFilePath = selectedContentProperties.filePath
                page.useStoredKeyFile = false
            }
        }
    }

    Connections {
        target: vault
        onBusyChanged: page.start()
        onMergeNeedsPassword: page.needsPassword = true
        onMergeFinished: {
            page.finished = true
            page.resultText = page.summary(added, modified, moved, deleted)
        }
        onMergeFailed: page.errorText = page.failureText(error)
    }

    SilicaFlickable {
        anchors.fill: parent
        contentHeight: column.height + Theme.paddingLarge

        PullDownMenu {
            visible: page.needsPassword && page.hasKeyFile

            MenuItem {
                text: qsTr("Remove key file")
                onClicked: {
                    page.keyFilePath = ""
                    page.useStoredKeyFile = false
                }
            }
        }

        Column {
            id: column

            width: parent.width
            spacing: Theme.paddingLarge

            PageHeader {
                title: qsTr("Merge with file")
                description: page.fileName(page.path)
            }

            BusyIndicator {
                anchors.horizontalCenter: parent.horizontalCenter
                size: BusyIndicatorSize.Medium
                running: page.merging || vault.saving
                visible: running
            }

            Paragraph {
                visible: page.needsPassword
                text: qsTr("This file does not open with the credentials of this database. Enter the master password of the file and choose its key file and hardware key if it uses them.")
                      + (databases.hardwareKeySlot(vault.databaseName) > 0
                         ? " " + qsTr("If you held another hardware key to the phone, go back and start again.") : "")
            }

            PasswordInput {
                id: passwordField

                visible: page.needsPassword
                label: qsTr("Master password of the file")
                errorText: !page.triedPassword ? ""
                         : keyBox.slot > 0 ? qsTr("Wrong password, key file or hardware key")
                                           : qsTr("Wrong password or key file")
                focus: visible
                EnterKey.enabled: page.canTry && !vault.busy
                EnterKey.onClicked: page.mergeWithPassword()
            }

            ValueButton {
                visible: page.needsPassword
                label: qsTr("Key file")
                value: page.keyFilePath.length > 0 ? page.fileName(page.keyFilePath)
                     : page.useStoredKeyFile ? qsTr("Stored key file") : qsTr("None")
                onClicked: pageStack.push(keyFilePicker)
            }

            HardwareKeyComboBox {
                id: keyBox

                visible: page.needsPassword
            }

            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                visible: page.needsPassword
                enabled: page.canTry && !vault.busy
                text: qsTr("Merge")
                onClicked: page.mergeWithPassword()
            }

            Paragraph {
                visible: page.errorText.length > 0
                color: Theme.errorColor
                text: page.errorText
            }

            Paragraph {
                visible: page.finished
                text: page.resultText
            }

            Paragraph {
                visible: page.finished && !vault.saving && !vault.dirty
                font.pixelSize: Theme.fontSizeSmall
                color: Theme.secondaryHighlightColor
                text: qsTr("The file stays where it is, and other apps can read it. Delete it once you no longer need it.")
            }

            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                visible: page.finished
                enabled: !vault.saving && !vault.dirty
                text: qsTr("Delete file")
                onClicked: remorse.execute(qsTr("Deleting the file"), function() {
                    Notices.show(vault.removeMergedFile() ? qsTr("File deleted")
                                                          : qsTr("The file could not be deleted"),
                                 Notice.Short)
                    pageStack.pop()
                })
            }

            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                visible: page.finished || page.errorText.length > 0
                enabled: !page.merging
                text: page.finished ? qsTr("Keep file") : qsTr("Back")
                onClicked: pageStack.pop()
            }
        }
    }
}
