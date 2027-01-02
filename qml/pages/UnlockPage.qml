import QtQuick 2.0
import Sailfish.Silica 1.0
import Sailfish.Pickers 1.0
import harbour.sailvault 1.0
import "../components"

Page {
    id: page

    readonly property bool isUnlockPage: true
    // Also while a lock waits for a task: a password entered then would be
    // lost.
    readonly property bool busy: vault.state === Vault.Unlocking || vault.locking
    // Also after a failed try, which can be repeated.
    readonly property bool waitingForKey: vault.state === Vault.Unlocking
                                          && (vault.keyState !== Vault.KeyIdle
                                              || vault.keyProblem !== Vault.NoError)
    property bool creating
    // The last unlock failed, but a version is kept that did open.
    property bool openedVersionKept
    // The slot of the hardware key that opens the chosen database, 0 for
    // none. The stored setting has no change signal; it changes on another
    // page.
    property int storedKeySlot: databases.hardwareKeySlot(vault.databaseName)
    readonly property int keySlot: adding ? keyBox.slot : storedKeySlot
    // A file from outside the app is unlocked and stored, instead of a
    // stored database.
    readonly property bool adding: vault.sourcePath.length > 0
    property var storedNames: databases.names()
    readonly property string addName: nameField.text.trim()
    readonly property bool addNameTaken: databases.exists(addName)
    readonly property bool hasDatabase: adding || storedNames.length > 0
    readonly property bool canUnlock: adding ? databases.isValidName(addName) && !addNameTaken
                                             : vault.databaseName.length > 0
    property bool passwordChosen
    readonly property bool withPin: vault.quickUnlockReady && !adding && !passwordChosen
    // The PIN has one attempt, which a slip should not use up. Only the
    // length counts: a stricter check looks as if it knew the PIN.
    readonly property bool pinComplete: pinField.text.length >= 6
    readonly property bool passwordError: vault.error === Vault.WrongCredentials
                                          || vault.error === Vault.WrongPin
    readonly property bool keyFileError: adding && (vault.error === Vault.InvalidKeyFile
                                                     || vault.error === Vault.KeyFileTooLarge)
    readonly property string hardwareKeyError: keyText.problem(vault.error, keySlot)
    readonly property bool databaseError: vault.error !== Vault.NoError && !passwordError
                                          && !keyFileError && hardwareKeyError.length === 0

    function fileName(path) {
        return path.substring(path.lastIndexOf("/") + 1)
    }

    function baseName(path) {
        var name = fileName(path)
        var dot = name.lastIndexOf(".")
        return dot > 0 ? name.substring(0, dot) : name
    }

    function cancelAdding() {
        vault.sourcePath = ""
        vault.sourceKeyFilePath = ""
    }

    function errorText(error) {
        switch (error) {
        case Vault.WrongCredentials:
            return keySlot > 0 ? qsTr("Wrong password, key file or hardware key")
                               : qsTr("Wrong password or key file")
        case Vault.WrongPin:
            return keySlot > 0 ? qsTr("Wrong PIN or hardware key, enter the master password")
                               : qsTr("Wrong PIN, enter the master password")
        case Vault.InvalidKeyFile: return qsTr("The key file is not valid")
        case Vault.KeyFileTooLarge: return qsTr("The key file is larger than %1 MB. Choose a smaller one in KeePassXC").arg(vault.maxKeyFileMegabytes)
        case Vault.NotKdbx: return qsTr("This file is not a KeePass database")
        case Vault.UnsupportedFormat: return qsTr("This database uses an unsupported format")
        case Vault.Corrupted: return qsTr("The database is damaged")
        case Vault.TooLarge: return qsTr("The database or its settings exceed the supported limits")
        case Vault.FileUnreadable: return qsTr("The file cannot be read")
        case Vault.FileUnwritable: return qsTr("The file cannot be written")
        case Vault.FileExists: return qsTr("A database with this name already exists")
        case Vault.ChangesDiscarded: return qsTr("Changes that were not saved were discarded when the database locked or the app closed")
        default: return ""
        }
    }

    // Said before a kept version is offered: a slip is far more likely.
    function credentialsHint() {
        if (vault.error !== Vault.WrongCredentials)
            return ""
        if (adding)
            return keySlot > 0 ? qsTr("If the database does not use a hardware key, set \"Hardware key\" to \"None\".")
                               : qsTr("If the database uses a hardware key, select its slot under \"Hardware key\".")
        return storedKeySlot > 0
                ? qsTr("Check the password for typing mistakes. If the database does not use a hardware key, or uses the other slot, change that under \"Hardware key\" in the menu of the database list.")
                : qsTr("Check the password for typing mistakes. If the database uses a hardware key, set it under \"Hardware key\" in the menu of the database list.")
    }

    function storedProtection() {
        if (withPin)
            return storedKeySlot > 0 ? qsTr("Reopens with the PIN and the hardware key together")
                                     : qsTr("Reopens with the PIN alone")
        var keyFile = databases.hasKeyFile(vault.databaseName)
        if (keyFile && storedKeySlot > 0)
            return qsTr("Opens with its stored key file and a hardware key")
        return keyFile ? qsTr("Opens with its stored key file")
                       : storedKeySlot > 0 ? qsTr("Opens with a hardware key") : ""
    }

    function createDatabase() {
        var dialog = pageStack.push(Qt.resolvedUrl("NewDatabaseDialog.qml"))
        dialog.accepted.connect(function() {
            page.creating = true
            vault.createDatabase(dialog.name, dialog.password, dialog.kdfLevel)
        })
    }

    function unlock() {
        if (!canUnlock || busy)
            return
        if (withPin)
            vault.unlockWithPin(pinField.text)
        else if (adding)
            vault.addDatabase(addName, passwordField.text, kdfBox.kdfLevel, keyBox.slot)
        else
            vault.unlock(passwordField.text)
        passwordField.text = ""
        pinField.text = ""
    }

    allowedOrientations: Orientation.All

    // Swiping back from the entry list leaves the database, so it locks
    // instead of staying open behind a page that looks locked.
    onStatusChanged: {
        if (status === PageStatus.Inactive) {
            pinField.text = ""
            if (waitingForKey)
                vault.cancelKey()
        }
        if (status === PageStatus.Active) {
            if (vault.state === Vault.Unlocked)
                vault.requestLock()
            storedNames = databases.names()
            storedKeySlot = databases.hardwareKeySlot(vault.databaseName)
            // A single database needs no choice, also after the chosen one
            // was deleted.
            if (vault.databaseName.length === 0 && storedNames.length === 1)
                vault.databaseName = storedNames[0]
        }
    }

    Component.onCompleted: nameField.text = baseName(vault.sourcePath)

    HardwareKeyText {
        id: keyText
    }

    Connections {
        target: vault
        onDatabaseNameChanged: page.storedKeySlot = databases.hardwareKeySlot(vault.databaseName)
        onSourcePathChanged: {
            nameField.text = page.baseName(vault.sourcePath)
            keyBox.select(0)
        }
        onErrorChanged: {
            page.openedVersionKept = !page.adding
                    && [Vault.WrongCredentials, Vault.Corrupted, Vault.NotKdbx].indexOf(vault.error) >= 0
                    && databases.hasOpenedVersion(vault.databaseName)
        }
        onStateChanged: {
            if (vault.state !== Vault.Unlocking)
                page.creating = false
            if (vault.state === Vault.Unlocked) {
                page.passwordChosen = false
                if (vault.addedOriginals.length > 0)
                    pageStack.push(Qt.resolvedUrl("AddedPage.qml"))
                else
                    pageStack.push(Qt.resolvedUrl("EntryListPage.qml"),
                                   { "groupId": "", "groupName": "SailVault" })
            }
        }
    }

    Component {
        id: sourcePicker
        FilePickerPage {
            nameFilters: ["*.kdbx"]
            onSelectedContentPropertiesChanged: vault.sourcePath = selectedContentProperties.filePath
        }
    }

    Component {
        id: keyFilePicker
        FilePickerPage {
            onSelectedContentPropertiesChanged: vault.sourceKeyFilePath = selectedContentProperties.filePath
        }
    }

    SilicaFlickable {
        anchors.fill: parent
        contentHeight: column.height + Theme.paddingLarge

        PullDownMenu {
            visible: !page.busy

            MenuItem {
                text: qsTr("About")
                onClicked: pageStack.push(Qt.resolvedUrl("AboutPage.qml"))
            }
            MenuItem {
                text: qsTr("New database")
                onClicked: page.createDatabase()
            }
            MenuItem {
                text: qsTr("Add existing database")
                onClicked: pageStack.push(sourcePicker)
            }
            MenuItem {
                visible: page.adding
                text: qsTr("Cancel adding")
                onClicked: page.cancelAdding()
            }
            MenuItem {
                visible: page.adding && vault.sourceKeyFilePath.length > 0
                text: qsTr("Remove key file")
                onClicked: vault.sourceKeyFilePath = ""
            }
        }

        Column {
            id: column

            width: parent.width
            spacing: Theme.paddingMedium
            enabled: !page.busy
            visible: !page.waitingForKey

            PageHeader {
                title: "SailVault"
                description: window.lockedAutomatically ? qsTr("Locked automatically") : ""
            }

            ValueButton {
                visible: page.hasDatabase
                label: qsTr("Database")
                value: page.adding ? page.fileName(vault.sourcePath)
                                   : vault.databaseName.length > 0 ? vault.databaseName
                                                                   : qsTr("Select")
                descriptionColor: page.databaseError ? Theme.errorColor
                                                     : Theme.secondaryHighlightColor
                description: page.databaseError ? page.errorText(vault.error)
                           : page.adding ? qsTr("SailVault keeps its own copy, which other apps cannot read")
                           : page.storedProtection()
                onClicked: pageStack.push(page.adding ? sourcePicker
                                                      : Qt.resolvedUrl("DatabasesPage.qml"))
            }

            TextField {
                id: nameField

                visible: page.adding
                width: parent.width
                label: qsTr("Name in SailVault")
                placeholderText: label
                errorHighlight: page.addName.length > 0 && !page.canUnlock
                description: page.addNameTaken ? qsTr("A database with this name already exists")
                           : page.addName.length > 0 && !databases.isValidName(page.addName)
                             ? qsTr("Not a valid name") : ""
                EnterKey.iconSource: "image://theme/icon-m-enter-next"
                EnterKey.onClicked: passwordField.focus = true
            }

            Paragraph {
                visible: page.adding && vault.sourceFromKdbx3
                font.pixelSize: Theme.fontSizeSmall
                color: Theme.secondaryHighlightColor
                text: qsTr("This file uses the older KDBX 3.1 format. SailVault stores it as KDBX 4 with the stronger Argon2id key derivation; KeePassXC opens it as before. The original file stays unchanged.")
            }

            ProtectionComboBox {
                id: kdfBox

                visible: page.adding && vault.sourceFromKdbx3
            }

            ValueButton {
                visible: page.adding
                label: qsTr("Key file")
                value: vault.sourceKeyFilePath.length > 0 ? page.fileName(vault.sourceKeyFilePath)
                                                          : qsTr("None")
                descriptionColor: Theme.errorColor
                description: page.keyFileError ? page.errorText(vault.error) : ""
                onClicked: pageStack.push(keyFilePicker)
            }

            HardwareKeyComboBox {
                id: keyBox

                visible: page.adding
            }

            PinInput {
                id: pinField

                visible: page.withPin
                label: qsTr("PIN")
                errorText: text.length === 0 || page.pinComplete ? "" : qsTr("At least 6 digits")
                EnterKey.enabled: page.pinComplete
                EnterKey.onClicked: page.unlock()
            }

            PasswordInput {
                id: passwordField

                visible: page.hasDatabase && !page.withPin
                label: qsTr("Master password")
                errorText: page.passwordError ? page.errorText(vault.error) : ""
                EnterKey.enabled: page.canUnlock
                EnterKey.onClicked: page.unlock()
                onTextChanged: {
                    if (text.length > 0)
                        vault.clearError()
                }
            }

            Paragraph {
                visible: page.hasDatabase && text.length > 0
                color: Theme.errorColor
                text: page.hardwareKeyError
            }

            Paragraph {
                visible: text.length > 0
                font.pixelSize: Theme.fontSizeSmall
                color: Theme.secondaryHighlightColor
                text: page.credentialsHint()
            }

            Paragraph {
                visible: page.openedVersionKept
                font.pixelSize: Theme.fontSizeSmall
                color: Theme.secondaryHighlightColor
                text: qsTr("Only if the database still does not open although everything is right, its last save may be unreadable. \"Restore last opened version\" in the menu of the database list then brings back an older version, without the changes saved since.")
            }

            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                visible: page.hasDatabase
                text: page.adding ? qsTr("Add and unlock") : qsTr("Unlock")
                enabled: page.canUnlock && (!page.withPin || page.pinComplete)
                onClicked: page.unlock()
            }

            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                visible: page.withPin
                text: qsTr("Use master password")
                onClicked: {
                    pinField.text = ""
                    page.passwordChosen = true
                    passwordField.forceActiveFocus()
                }
            }

            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                visible: !page.hasDatabase
                text: qsTr("New database")
                onClicked: page.createDatabase()
            }

            Button {
                anchors.horizontalCenter: parent.horizontalCenter
                visible: !page.hasDatabase
                text: qsTr("Add existing database")
                onClicked: pageStack.push(sourcePicker)
            }

            Paragraph {
                visible: !page.hasDatabase
                font.pixelSize: Theme.fontSizeSmall
                color: Theme.secondaryHighlightColor
                horizontalAlignment: Text.AlignHCenter
                text: qsTr("An existing database can be added from Documents, Downloads or a memory card.")
            }
        }
    }

    HardwareKeyWait {
        anchors.verticalCenter: parent.verticalCenter
        visible: page.waitingForKey
        slot: page.keySlot
        onCancelled: vault.cancelKey()
    }

    BusyLabel {
        running: page.busy && !page.waitingForKey
        text: vault.locking ? qsTr("Locking")
                            : page.creating ? qsTr("Creating database")
                            : page.adding ? qsTr("Adding database") : qsTr("Unlocking")
    }
}
