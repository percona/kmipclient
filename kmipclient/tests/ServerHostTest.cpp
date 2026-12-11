/* Copyright (c) 2026 Percona LLC and/or its affiliates. All rights reserved.
 *
 * This file is dual licensed under the terms of the Apache 2.0 License and
 * the BSD 3-Clause License. See the LICENSE file in the root of this
 * repository for more information.
 */

// The KMIP server host is a host name or an IP address, without a port; an
// IPv6 address may be in brackets and may have a zone ID. Anything else is
// refused before connecting, whatever the TLS options and through every
// entry point.

#include "TlsTestServer.hpp"
#include "kmipclient/Kmip.hpp"
#include "kmipclient/KmipClientPool.hpp"
#include "kmipclient/KmipIOException.hpp"
#include "kmipclient/NetClientOpenSSL.hpp"

#include <chrono>
#include <functional>
#include <gtest/gtest.h>
#include <string>

#ifndef _WIN32
  #include <net/if.h>
#endif

using kmipclient::KmipIOException;
using kmipclient::NetClientOpenSSL;
using kmipclient::test::ipv6_loopback_available;
using kmipclient::test::Loopback;
using kmipclient::test::TempDir;
using kmipclient::test::TestCert;
using kmipclient::test::TlsTestServer;

namespace {

  // Expects @p connect to throw the KmipIOException for a refused host, with
  // @p error in its message.
  void expect_refused(
      const std::string &what,
      const std::string &error,
      const std::function<void()> &connect
  ) {
    try {
      connect();
      ADD_FAILURE() << what << ": not refused";
    } catch (const KmipIOException &e) {
      EXPECT_EQ(e.code().value(), kmipcore::KMIP_IO_FAILURE) << what;
      EXPECT_NE(std::string(e.what()).find(error), std::string::npos)
          << what << ": " << e.what();
    }
  }

  // "[::1%<index>]" with the index of the loopback interface, or "" where
  // the test does not know its name.
  std::string scoped_ipv6_loopback() {
#if defined(__linux__)
    const unsigned index = if_nametoindex("lo");
#elif defined(__APPLE__)
    const unsigned index = if_nametoindex("lo0");
#else
    const unsigned index = 0;
#endif
    return index == 0 ? "" : "[::1%" + std::to_string(index) + "]";
  }

}  // namespace

// No server is needed: the host is checked before anything else, so port 1
// and missing certificate files are never used.
TEST(ServerHostTest, InvalidHostsAreRefused) {
  const std::string empty = "host name must not be empty";
  const std::string nul = "contains a NUL byte";
  const auto invalid = [](const std::string &host) {
    return "host '" + host + "' is not a host name or an IP address";
  };
  const struct {
    std::string host;
    std::string error;
  } hosts[] = {
      {"", empty},
      {std::string("\0kms.example", 12), "host '' " + nul},
      {std::string("127.0.0.1\0kms.example", 21), "host '127.0.0.1' " + nul},
      {":", invalid(":")},
      {":5696", invalid(":5696")},
      {"*", invalid("*")},
      {"*:5696", invalid("*:5696")},
      {"kms.example:5696", invalid("kms.example:5696")},
      {"127.0.0.1:5696", invalid("127.0.0.1:5696")},
      {"a:b:c", invalid("a:b:c")},
      {"[]", invalid("[]")},
      {"[", invalid("[")},
      {"[::1", invalid("[::1")},
      {"[::1]:5696", invalid("[::1]:5696")},
      {"[127.0.0.1]", invalid("[127.0.0.1]")},
      {"[kms.example]", invalid("[kms.example]")},
      {"kms example", invalid("kms example")},
      {"kms.example/keys", invalid("kms.example/keys")},
      {"kms.example%1", invalid("kms.example%1")},
      {"[::1%]", invalid("[::1%]")},
      {"[::1%a b]", invalid("[::1%a b]")},
      {"[::1%a\tb]", invalid("[::1%a\tb]")},
      {"[::1%a/b]", invalid("[::1%a/b]")},
      {"[::1%a]b]", invalid("[::1%a]b]")},
      {"::1%a]", invalid("::1%a]")},
      {"[::1%a\rb]", invalid("[::1%a\rb]")},
      {"[::1%a\x1b[2J]", invalid("[::1%a\x1b[2J]")},
      {"[::1%a\177b]", invalid("[::1%a\177b]")},  // DEL
      {"fe80::1%eth0:5696", invalid("fe80::1%eth0:5696")},
      {"[fe80::1%eth0:5696]", invalid("[fe80::1%eth0:5696]")},
      // OpenSSL 1.1.1 and 3.0 parse these as IPv6 addresses.
      {"::ffff:127.0.0.1 ", invalid("::ffff:127.0.0.1 ")},
      {"::ffff:+127.+0.+0.+1", invalid("::ffff:+127.+0.+0.+1")},
      {"[::ffff:127.0.0.1 ]", invalid("[::ffff:127.0.0.1 ]")},
      {"::ffff:127.0.0.1x", invalid("::ffff:127.0.0.1x")},
      {"::ffff:010.0.0.1", invalid("::ffff:010.0.0.1")},
      {"::ffff:10.0.0.01", invalid("::ffff:10.0.0.01")},
      // The socket would read these IPv4 forms differently from the
      // certificate check.
      {"0177.0.0.1", invalid("0177.0.0.1")},
      {"10.0.0.010", invalid("10.0.0.010")},
      {"0x7f.0.0.1", invalid("0x7f.0.0.1")},
      {"127.1", invalid("127.1")},
      // getaddrinfo() refuses these, but the certificate check read them as
      // IPv4 addresses; no DNS name is only digits and dots.
      {"08.0.0.1", invalid("08.0.0.1")},
      {"10.0.0.08", invalid("10.0.0.08")},
      {"4294967423.0.0.1", invalid("4294967423.0.0.1")},
      {"10.0.0.1.5", invalid("10.0.0.1.5")},
      {"::ffff:4294967423.0.0.1", invalid("::ffff:4294967423.0.0.1")},
      {"::ffff:127.0.0.1a", invalid("::ffff:127.0.0.1a")},
      {"::ffff:127.0.0.1.5", invalid("::ffff:127.0.0.1.5")},
  };
  const NetClientOpenSSL::TlsVerificationOptions options[] = {
      {true, true}, {false, false}
  };
  for (const auto &[host, error] : hosts) {
    for (const auto &tls : options) {
      expect_refused(
          "host '" + std::string(host.c_str()) + "' (" +
              std::to_string(host.size()) + " bytes), verify " +
              std::to_string(tls.peer_verification),
          error,
          [&] {
            NetClientOpenSSL client(
                host, "1", "no-cert.pem", "no-key.pem", "no-ca.pem", 2000, tls
            );
            client.connect();
          }
      );
    }
  }

  // Controls: these hosts pass the host check and fail only at the missing
  // certificate files.
  for (const char *host :
       {"::ffff:127.0.0.1",
        "kms.example",
        "localhost",
        "kms_1.example",
        "10.0.0.1.example",
        "0xserver",
        "[fe80::1%kmip+lan]",
        "[::1%eth#1]",
        "fe80::1%kmip+lan",
        "[fe80::1%wlan\xc3\xa9]"}) {  // UTF-8 "wlané"
    expect_refused(host, "Loading client certificate failed", [&] {
      NetClientOpenSSL client(
          host, "1", "no-cert.pem", "no-key.pem", "no-ca.pem", 2000
      );
      client.connect();
    });
  }

  expect_refused("Kmip", empty, [] {
    kmipclient::Kmip kmip(
        "", "1", "no-cert.pem", "no-key.pem", "no-ca.pem", 2000
    );
  });
  kmipclient::KmipClientPool pool(
      kmipclient::KmipClientPool::Config{
          .host = "",
          .port = "1",
          .client_cert = "no-cert.pem",
          .client_key = "no-key.pem",
          .server_ca_cert = "no-ca.pem",
          .timeout_ms = 2000,
      }
  );
  expect_refused("KmipClientPool", empty, [&] { (void) pool.borrow(); });
}

// IP addresses connect with full verification, the IPv6 loopback in every
// spelling, and only to a certificate for that address.
TEST(ServerHostTest, IpAddressHostsAreVerified) {
  const std::string scoped = scoped_ipv6_loopback();
  const struct {
    std::string host;
    Loopback loopback;
    const char *san;
    bool matches;
  } hosts[] = {
      {"127.0.0.1", Loopback::IPv4, "IP:127.0.0.1", true},
      {"::1", Loopback::IPv6, "IP:::1", true},
      {"[::1]", Loopback::IPv6, "IP:::1", true},
      {scoped, Loopback::IPv6, "IP:::1", true},
      {"::1", Loopback::IPv6, "IP:2001:db8::1", false},
      {"[::1]", Loopback::IPv6, "IP:2001:db8::1", false},
  };
  const bool ipv6 = ipv6_loopback_available();
  for (const auto &h : hosts) {
    if (h.host.empty() || (h.loopback == Loopback::IPv6 && !ipv6)) {
      continue;
    }
    SCOPED_TRACE(h.host + " to " + h.san);
    TempDir dir;
    TestCert cert(dir, "server", h.san);
    TlsTestServer server(cert, {}, std::chrono::seconds(5), h.loopback);
    NetClientOpenSSL client(
        h.host, server.port(), cert.cert(), cert.key(), cert.cert(), 2000
    );
    if (!h.matches) {
      expect_refused(h.host, "certificate verify failed", [&] {
        client.connect();
      });
      continue;
    }
    EXPECT_TRUE(client.connect());
    // With TLS 1.3 the client is done first: wait for the server's side
    // before closing.
    EXPECT_TRUE(server.wait_for_handshakes(1));
    client.close();
  }
  if (!ipv6) {
    GTEST_SKIP() << "the host has no IPv6 loopback";
  }
}

// The zone ID reaches the socket: one that names no interface fails to
// connect, while the address without it would connect. Linux only: glibc's
// getaddrinfo() refuses such a zone ID, macOS connects to ::1 anyway.
TEST(ServerHostTest, ZoneIdReachesTheSocket) {
#if !defined(__linux__)
  GTEST_SKIP() << "only glibc's getaddrinfo() refuses an unknown zone ID";
#endif
  if (!ipv6_loopback_available()) {
    GTEST_SKIP() << "the host has no IPv6 loopback";
  }
  TempDir dir;
  TestCert cert(dir, "server", "IP:::1");
  TlsTestServer server(cert, {}, std::chrono::seconds(5), Loopback::IPv6);
  for (const char *host : {"[::1%kmip+none]", "::1%kmip+none"}) {
    NetClientOpenSSL client(
        host, server.port(), cert.cert(), cert.key(), cert.cert(), 2000
    );
    expect_refused(host, "BIO_do_connect failed", [&] { client.connect(); });
  }
  // Control: the same address and server without the zone ID.
  NetClientOpenSSL client(
      "[::1]", server.port(), cert.cert(), cert.key(), cert.cert(), 2000
  );
  EXPECT_TRUE(client.connect());
  EXPECT_TRUE(server.wait_for_handshakes(1));
  client.close();
}
