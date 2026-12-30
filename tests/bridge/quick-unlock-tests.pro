# Tests of reopening a locked database with a PIN, on the host with the real
# Vault and core. Built and run by tools/run-bridge-tests.sh.
TARGET = quick-unlock-tests
include(bridge.pri)
DEFINES += FIXTURES=\\\"$$ROOT/core/tests/fixtures\\\"

SOURCES += tst_quickunlock.cpp
