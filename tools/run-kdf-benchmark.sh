#!/bin/sh
# Runs core/examples/kdf_benchmark.rs on the configured sfdk device. Keep the
# screen on: the phone falls asleep during the longer measurements.
#
# Usage: tools/run-kdf-benchmark.sh
exec "$(dirname "$0")/run-core-example.sh" kdf_benchmark
