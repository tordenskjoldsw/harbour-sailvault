# Tests of the C++ bridge that run on the host, against the host build of the
# Rust core and the real strength estimator. Built and run by
# tools/run-bridge-tests.sh, which passes CORE_LIB.
TARGET = bridge-tests
include(bridge.pri)

SOURCES += tst_passwordreport.cpp
