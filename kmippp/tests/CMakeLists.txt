# TlsTestServer.hpp, TempDir.hpp and TestSockets.hpp are copies of
# kmipclient/tests/ on percona/kmipclient master (654fd8a). They need
# OpenSSL 1.1.1 or later (BIO_set_callback_ex()).
add_executable(kmippp_test kmippp_tls_test.cpp)
set_target_properties(kmippp_test PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED YES)
target_link_libraries(kmippp_test PRIVATE kmippp GTest::gtest_main)
include(GoogleTest)
gtest_discover_tests(kmippp_test)
