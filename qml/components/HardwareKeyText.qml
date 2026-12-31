import QtQuick 2.0
import harbour.sailvault 1.0

// Texts for what can go wrong with a hardware key, shared by the pages that
// ask for one. Empty for other errors.
QtObject {
    function problem(error, slot) {
        switch (error) {
        case Vault.NfcUnavailable: return qsTr("NFC is not available on this phone")
        case Vault.NfcOff: return qsTr("NFC is switched off. Turn it on in Settings > NFC")
        case Vault.KeyNotFound: return qsTr("No hardware key found")
        case Vault.NotAKey: return qsTr("This is not a hardware key with challenge-response")
        case Vault.SlotEmpty: return qsTr("Slot %1 of the key is not set up for challenge-response. Try the other slot").arg(slot)
        case Vault.KeyRemoved: return qsTr("The key was moved away too early. Hold it until the phone confirms")
        case Vault.OtherKey: return qsTr("This is not the key the database was opened with")
        case Vault.KeyNeeded: return qsTr("This needs your hardware key")
        case Vault.Kdbx3HardwareKey: return qsTr("KDBX 3.1 databases with a hardware key are not supported. Convert the database to KDBX 4 in KeePassXC")
        default: return ""
        }
    }
}
