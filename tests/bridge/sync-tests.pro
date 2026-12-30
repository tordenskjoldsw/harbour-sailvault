# Tests of the sync that run on the host: the real Sync and Vault against a
# Nextcloud in memory. Built and run by tools/run-bridge-tests.sh.
TARGET = sync-tests
include(bridge.pri)
QT += network

HEADERS += \
    $$ROOT/src/nextcloud.h \
    $$ROOT/src/sync.h \
    fakenextcloud.h

SOURCES += \
    $$ROOT/src/sync.cpp \
    fakenextcloud.cpp \
    tst_sync.cpp
