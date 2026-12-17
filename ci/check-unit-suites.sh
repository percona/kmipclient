#!/usr/bin/env bash
# Fails when a platform-independent unit suite is absent from the ctest log,
# or when a Google Test suite has no passing test, so an empty or all-skipped
# test run cannot pass CI.
set -euo pipefail

log="${1:?usage: check-unit-suites.sh <LastTest.log>}"

# One name per line, sorted, so that a PR adding a suite adds one line.
programs=(
  kmip_core_test
  kmip_parser_test
  kmip_secure_memory_test
  kmip_serialization_buffer_test
)
# Google Test suites need a test that passed: one whose tests were all
# skipped does not count.
gtest_suites=(
  EncodingTest
  GetKeyFormatTest
  GetResponseCheckTest
  IOUtilsTest
  KeyGeneratorTest
  KeyReaderTest
  KeyWriterTest
  KmipFacadeTlsTest
  LocatePagingTest
  NameTypeRequestTest
  NetClientDeadlineTest
  NetClientOpenSSLTest
  NetClientTest
  NetClientTlsOptionsTest
  ServerHostTest
  TlsPlaintextTest
  TlsTestServerTest
)

status=0
for suite in "${programs[@]}"; do
  if ! grep -q "$suite" "$log"; then
    echo "::error::unit suite $suite did not run"
    status=1
  fi
done
for suite in "${gtest_suites[@]}"; do
  if ! grep -qF "[       OK ] $suite." "$log"; then
    echo "::error::no test of unit suite $suite passed"
    status=1
  fi
done
exit $status
