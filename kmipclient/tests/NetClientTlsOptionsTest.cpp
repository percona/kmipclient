/* Copyright (c) 2026 Percona LLC and/or its affiliates. All rights reserved.
 *
 * This file is dual licensed under the terms of the Apache 2.0 License and
 * the BSD 3-Clause License. See the LICENSE file in the root of this
 * repository for more information.
 */

// NetClientOpenSSL applies NetClient::TlsProtocolOptions to its handshake.

#include "TlsTestServer.hpp"
#include "kmipclient/KmipClientPool.hpp"
#include "kmipclient/KmipIOException.hpp"
#include "kmipclient/NetClientOpenSSL.hpp"

#include <chrono>
#include <gtest/gtest.h>
#include <memory>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdexcept>
#include <string>

using kmipclient::NetClient;
using kmipclient::NetClientOpenSSL;
using kmipclient::test::Loopback;
using kmipclient::test::TempDir;
using kmipclient::test::TestCert;
using kmipclient::test::TlsTestServer;

namespace {

  constexpr const char *kNoTls12 =
      "the OpenSSL configuration does not allow TLS 1.2";
  constexpr const char *kNoTls13 =
      "the OpenSSL configuration does not allow TLS 1.3";

  void check(bool ok, const char *what) {
    if (!ok) {
      throw std::runtime_error(std::string("server ") + what + " failed");
    }
  }

  // Whether the system OpenSSL configuration lets a client use @p version.
  bool system_allows(long version) {
    const std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(
        SSL_CTX_new(TLS_client_method()), SSL_CTX_free
    );
    if (!ctx) {
      return false;
    }
    const long min = SSL_CTX_get_min_proto_version(ctx.get());
    const long max = SSL_CTX_get_max_proto_version(ctx.get());
    return (min == 0 || min <= version) && (max == 0 || version <= max);
  }

  void only_version(SSL_CTX *ctx, long version) {
    check(
        SSL_CTX_set_min_proto_version(ctx, version) == 1 &&
            SSL_CTX_set_max_proto_version(ctx, version) == 1,
        "protocol version"
    );
  }

  bool contains(const std::string &text, const std::string &part) {
    return text.find(part) != std::string::npos;
  }

  class NetClientTlsOptionsTest : public ::testing::Test {
  protected:
    TempDir dir;
    TestCert cert{dir, "server", "IP:127.0.0.1"};

    // A server whose SSL_CTX @p configure restricts.
    TlsTestServer server_with(const TlsTestServer::Configure &configure) {
      return TlsTestServer(
          cert, {}, std::chrono::seconds(5), Loopback::IPv4, configure
      );
    }

    // Connects to @p server with @p options. Returns the error, or "".
    std::string connect(
        const TlsTestServer &server,
        const NetClient::TlsProtocolOptions &options
    ) {
      NetClientOpenSSL client(
          "127.0.0.1",
          server.port(),
          cert.cert(),
          cert.key(),
          cert.cert(),
          2000,
          {},
          options
      );
      try {
        client.connect();
      } catch (const kmipclient::KmipIOException &e) {
        return e.what();
      }
      // With TLS 1.3 the client is done first, and closing it can end the
      // server's handshake. Each test connects once to its own server.
      if (!server.wait_for_handshakes(1)) {
        return "server did not complete the handshake";
      }
      return "";
    }
  };

  TEST_F(NetClientTlsOptionsTest, DefaultOptionsConnect) {
    TlsTestServer server{cert};
    EXPECT_EQ(connect(server, {}), "");
  }

  TEST_F(NetClientTlsOptionsTest, GroupMatchConnects) {
    TlsTestServer server = server_with([](SSL_CTX *ctx) {
      check(SSL_CTX_set1_groups_list(ctx, "P-256") == 1, "groups");
    });
    EXPECT_EQ(connect(server, {.groups = "P-256"}), "");
  }

  TEST_F(NetClientTlsOptionsTest, GroupMismatchFailsConnect) {
    TlsTestServer server = server_with([](SSL_CTX *ctx) {
      check(SSL_CTX_set1_groups_list(ctx, "X25519") == 1, "groups");
    });
    const std::string error = connect(server, {.groups = "P-256"});
    EXPECT_TRUE(contains(error, "BIO_do_connect failed")) << error;
    EXPECT_TRUE(contains(error, "alert handshake failure")) << error;
    EXPECT_EQ(server.handshakes(), 0);
  }

  TEST_F(NetClientTlsOptionsTest, UnknownGroupNamesOption) {
    TlsTestServer server{cert};
    const std::string error = connect(server, {.groups = "NoSuchGroup"});
    EXPECT_TRUE(
        contains(error, "Failed to apply TLS option groups='NoSuchGroup'")
    ) << error;
    EXPECT_FALSE(contains(error, "Unknown OpenSSL error")) << error;
    EXPECT_EQ(server.handshakes(), 0);
  }

  // An error left on the thread's queue before connect() is not reported
  // as the reason.
  TEST_F(NetClientTlsOptionsTest, OptionErrorOmitsEarlierErrors) {
    TlsTestServer server{cert};
    ERR_clear_error();
    EXPECT_EQ(
        BIO_new_file((dir.path() / "missing").string().c_str(), "r"), nullptr
    );
    ASSERT_NE(ERR_peek_error(), 0UL);
    const std::string error = connect(server, {.groups = "NoSuchGroup"});
    EXPECT_TRUE(
        contains(error, "Failed to apply TLS option groups='NoSuchGroup'")
    ) << error;
    EXPECT_FALSE(contains(error, "BIO routines")) << error;
    EXPECT_FALSE(contains(error, "system library")) << error;
    ERR_clear_error();
  }

  // Each server allows TLS 1.3 only, so the TLS 1.3 cipher suite decides.
  TEST_F(NetClientTlsOptionsTest, CipherSuiteMatchConnects) {
    if (!system_allows(TLS1_3_VERSION)) {
      GTEST_SKIP() << kNoTls13;
    }
    TlsTestServer server = server_with([](SSL_CTX *ctx) {
      only_version(ctx, TLS1_3_VERSION);
      check(
          SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384") == 1,
          "cipher suites"
      );
    });
    EXPECT_EQ(connect(server, {.cipher_suites = "TLS_AES_256_GCM_SHA384"}), "");
  }

  TEST_F(NetClientTlsOptionsTest, CipherSuiteMismatchFailsConnect) {
    if (!system_allows(TLS1_3_VERSION)) {
      GTEST_SKIP() << kNoTls13;
    }
    TlsTestServer server = server_with([](SSL_CTX *ctx) {
      only_version(ctx, TLS1_3_VERSION);
      check(
          SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384") == 1,
          "cipher suites"
      );
    });
    const std::string error =
        connect(server, {.cipher_suites = "TLS_AES_128_GCM_SHA256"});
    EXPECT_TRUE(contains(error, "BIO_do_connect failed")) << error;
    EXPECT_TRUE(contains(error, "alert handshake failure")) << error;
    EXPECT_EQ(server.handshakes(), 0);
  }

  TEST_F(NetClientTlsOptionsTest, UnknownCipherSuiteNamesOption) {
    TlsTestServer server{cert};
    const std::string error = connect(server, {.cipher_suites = "NoSuchSuite"});
    EXPECT_TRUE(contains(
        error, "Failed to apply TLS option cipher_suites='NoSuchSuite'"
    )) << error;
    EXPECT_FALSE(contains(error, "Unknown OpenSSL error")) << error;
    EXPECT_EQ(server.handshakes(), 0);
  }

  // The server certificate has an EC P-256 key.
  TEST_F(NetClientTlsOptionsTest, SignatureAlgorithmMatchConnects) {
    TlsTestServer server{cert};
    EXPECT_EQ(connect(server, {.signature_algorithms = "ECDSA+SHA256"}), "");
  }

  TEST_F(NetClientTlsOptionsTest, SignatureAlgorithmMismatchFailsConnect) {
    TlsTestServer server{cert};
    const std::string error =
        connect(server, {.signature_algorithms = "RSA-PSS+SHA256"});
    EXPECT_TRUE(contains(error, "BIO_do_connect failed")) << error;
    EXPECT_TRUE(contains(error, "alert handshake failure")) << error;
    EXPECT_EQ(server.handshakes(), 0);
  }

  TEST_F(NetClientTlsOptionsTest, UnknownSignatureAlgorithmNamesOption) {
    TlsTestServer server{cert};
    const std::string error =
        connect(server, {.signature_algorithms = "NoSuchAlg"});
    EXPECT_TRUE(contains(
        error, "Failed to apply TLS option signature_algorithms='NoSuchAlg'"
    )) << error;
    EXPECT_FALSE(contains(error, "Unknown OpenSSL error")) << error;
    EXPECT_EQ(server.handshakes(), 0);
  }

  TEST_F(NetClientTlsOptionsTest, MinVersion13RejectsTls12Server) {
    if (!system_allows(TLS1_2_VERSION) || !system_allows(TLS1_3_VERSION)) {
      GTEST_SKIP() << "the OpenSSL configuration does not allow TLS 1.2 and "
                      "TLS 1.3";
    }
    TlsTestServer server =
        server_with([](SSL_CTX *ctx) { only_version(ctx, TLS1_2_VERSION); });
    const std::string error = connect(server, {.min_version = "1.3"});
    EXPECT_TRUE(contains(error, "BIO_do_connect failed")) << error;
    EXPECT_TRUE(contains(error, "alert protocol version")) << error;
    EXPECT_EQ(server.handshakes(), 0);
  }

  TEST_F(NetClientTlsOptionsTest, MinVersion12AcceptsTls12Server) {
    if (!system_allows(TLS1_2_VERSION)) {
      GTEST_SKIP() << kNoTls12;
    }
    TlsTestServer server =
        server_with([](SSL_CTX *ctx) { only_version(ctx, TLS1_2_VERSION); });
    EXPECT_EQ(connect(server, {.min_version = "1.2"}), "");
  }

  TEST_F(NetClientTlsOptionsTest, InvalidMinVersionNamesOption) {
    TlsTestServer server{cert};
    const std::string error = connect(server, {.min_version = "1.1"});
    EXPECT_TRUE(contains(
        error, "Invalid TLS option min_version='1.1': expected 1.2 or 1.3"
    )) << error;
    EXPECT_EQ(server.handshakes(), 0);
  }

  TEST_F(NetClientTlsOptionsTest, SetTlsProtocolAppliesOnNextConnect) {
    TlsTestServer server{cert};
    NetClientOpenSSL client(
        "127.0.0.1", server.port(), cert.cert(), cert.key(), cert.cert(), 2000
    );
    client.set_tls_protocol({.min_version = "1.1"});
    EXPECT_EQ(client.tls_protocol().min_version, "1.1");
    try {
      client.connect();
      ADD_FAILURE() << "connect() accepted min_version 1.1";
    } catch (const kmipclient::KmipIOException &e) {
      EXPECT_TRUE(contains(e.what(), "Invalid TLS option min_version='1.1'"))
          << e.what();
    }
    EXPECT_EQ(server.handshakes(), 0);
  }

  TEST_F(NetClientTlsOptionsTest, PoolAppliesOptions) {
    TlsTestServer server{cert};
    kmipclient::KmipClientPool pool(
        kmipclient::KmipClientPool::Config{
            .host = "127.0.0.1",
            .port = server.port(),
            .client_cert = cert.cert(),
            .client_key = cert.key(),
            .server_ca_cert = cert.cert(),
            .timeout_ms = 2000,
            .tls_protocol = {.min_version = "1.1"},
        }
    );
    try {
      (void) pool.borrow();
      ADD_FAILURE() << "borrow() accepted min_version 1.1";
    } catch (const kmipclient::KmipIOException &e) {
      EXPECT_TRUE(contains(e.what(), "Invalid TLS option min_version='1.1'"))
          << e.what();
    }
    EXPECT_EQ(server.handshakes(), 0);
  }

}  // namespace
