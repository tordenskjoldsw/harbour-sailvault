TARGET = harbour-sailvault

CONFIG += sailfishapp
QT += network dbus

HEADERS += \
    src/autolock.h \
    src/boottime.h \
    src/clipboardguard.h \
    src/corebridge.h \
    src/databasefile.h \
    src/databases.h \
    src/entrylistmodel.h \
    src/importer.h \
    src/keycontact.h \
    src/nextcloud.h \
    src/nfckey.h \
    src/passwordstrength.h \
    src/sync.h \
    src/estimator.h \
    src/quickunlock.h \
    src/vault.h \
    src/vaulttasks.h \
    src/wipedstack.h

SOURCES += \
    src/autolock.cpp \
    src/clipboardguard.cpp \
    src/databasefile.cpp \
    src/databases.cpp \
    src/entrylistmodel.cpp \
    src/importer.cpp \
    src/keycontact.cpp \
    src/main.cpp \
    src/nextcloud.cpp \
    src/nfckey.cpp \
    src/passwordstrength.cpp \
    src/sync.cpp \
    src/quickunlock.cpp \
    src/vault.cpp \
    src/vaulttasks.cpp

INCLUDEPATH += core/include

# The password strength estimator, an unchanged copy of zxcvbn-c with its
# dictionary compiled in (third_party/zxcvbn/README.md). src/estimator.c
# includes zxcvbn.c and gives it a heap that is wiped.
SOURCES += src/estimator.c src/wipedstack.c
INCLUDEPATH += third_party/zxcvbn

# The spec passes the package version; the About page shows it. Builds
# without one, such as from Qt Creator, show a development version.
APP_VERSION = $$VERSION
isEmpty(APP_VERSION): APP_VERSION = 0.0.0+dev
DEFINES += APP_VERSION=\\\"$$APP_VERSION\\\"

# The Rust core is built on the computer before this, see
# tools/build-core.sh.
equals(QT_ARCH, arm64): RUST_TRIPLE = aarch64-unknown-linux-gnu
else:equals(QT_ARCH, arm): RUST_TRIPLE = armv7-unknown-linux-gnueabihf
else: error("Unsupported QT_ARCH for the Rust core: $$QT_ARCH")

RUST_STATICLIB = $$PWD/build-core/$$RUST_TRIPLE/release/libsailvault_core.a
!exists($$RUST_STATICLIB): error("Run tools/build-core.sh first")
PRE_TARGETDEPS += $$RUST_STATICLIB

LIBS += $$RUST_STATICLIB -lpthread -ldl -lm

# Full RELRO (read-only GOT after startup) and no symbol table in the
# shipped binary.
QMAKE_LFLAGS += -Wl,-z,relro,-z,now -s

DISTFILES += \
    qml/harbour-sailvault.qml \
    qml/components/Paragraph.qml \
    qml/components/PasswordInput.qml \
    qml/components/MasterPasswordInput.qml \
    qml/components/PinInput.qml \
    qml/components/ProtectionComboBox.qml \
    qml/components/StrengthIndicator.qml \
    qml/components/HardwareKeyComboBox.qml \
    qml/components/HardwareKeyText.qml \
    qml/components/HardwareKeyWait.qml \
    qml/components/SyncText.qml \
    qml/components/TwoLineLabel.qml \
    qml/cover/CoverPage.qml \
    qml/pages/AddedPage.qml \
    qml/pages/CertificateDialog.qml \
    qml/pages/ConfirmPasswordDialog.qml \
    qml/pages/DatabasesPage.qml \
    qml/pages/EntryListPage.qml \
    qml/pages/GroupDialog.qml \
    qml/pages/ImportPage.qml \
    qml/pages/EntryPage.qml \
    qml/pages/ExcludedEntriesPage.qml \
    qml/pages/EntryDialog.qml \
    qml/pages/HardwareKeyDialog.qml \
    qml/pages/HardwareKeyPage.qml \
    qml/pages/HistoryPage.qml \
    qml/pages/MergePage.qml \
    qml/pages/MovePage.qml \
    qml/pages/NewDatabaseDialog.qml \
    qml/pages/PasswordReportPage.qml \
    qml/pages/PinDialog.qml \
    qml/pages/QuickUnlockPage.qml \
    qml/pages/RestoreDialog.qml \
    qml/pages/SaveCopyDialog.qml \
    qml/pages/AboutPage.qml \
    qml/pages/SettingsPage.qml \
    qml/pages/SyncConfirmDialog.qml \
    qml/pages/SyncSetupPage.qml \
    qml/pages/ThirdPartyPage.qml \
    qml/pages/thirdparty.js \
    qml/pages/UnlockPage.qml \
    rpm/harbour-sailvault.spec \
    harbour-sailvault.desktop

SAILFISHAPP_ICONS = 86x86 108x108 128x128 172x172
