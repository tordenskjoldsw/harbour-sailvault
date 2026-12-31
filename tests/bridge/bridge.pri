# What every test of the C++ bridge is built from.
TEMPLATE = app
QT += core dbus gui testlib
CONFIG += console c++11
CONFIG -= app_bundle

isEmpty(CORE_LIB): error("Run tools/run-bridge-tests.sh; it passes CORE_LIB.")

ROOT = $$PWD/../..
INCLUDEPATH += $$ROOT/src $$ROOT/core/include $$ROOT/third_party/zxcvbn

HEADERS += \
    $$ROOT/src/autolock.h \
    $$ROOT/src/clipboardguard.h \
    $$ROOT/src/databases.h \
    $$ROOT/src/keycontact.h \
    $$ROOT/src/nfckey.h \
    $$ROOT/src/quickunlock.h \
    $$ROOT/src/vault.h

SOURCES += \
    $$ROOT/src/autolock.cpp \
    $$ROOT/src/clipboardguard.cpp \
    $$ROOT/src/databasefile.cpp \
    $$ROOT/src/databases.cpp \
    $$ROOT/src/estimator.c \
    $$ROOT/src/keycontact.cpp \
    $$ROOT/src/nfckey.cpp \
    $$ROOT/src/quickunlock.cpp \
    $$ROOT/src/vault.cpp \
    $$ROOT/src/vaulttasks.cpp \
    $$ROOT/src/wipedstack.c

LIBS += $$CORE_LIB -lpthread -ldl -lm
