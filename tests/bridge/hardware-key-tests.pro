# Tests of databases with a hardware key, on the host: the real Vault, Sync
# and core against an NFC service and a key in memory, on a private D-Bus.
# Built and run by tools/run-bridge-tests.sh; needs dbus-daemon.
TARGET = hardware-key-tests
include(bridge.pri)
QT += network
DEFINES += FIXTURES=\\\"$$ROOT/core/tests/fixtures\\\"

HEADERS += \
    $$ROOT/src/importer.h \
    $$ROOT/src/nextcloud.h \
    $$ROOT/src/sync.h \
    fakenextcloud.h \
    fakenfc.h

SOURCES += \
    $$ROOT/src/importer.cpp \
    $$ROOT/src/sync.cpp \
    fakenextcloud.cpp \
    fakenfc.cpp \
    tst_hardwarekey.cpp
