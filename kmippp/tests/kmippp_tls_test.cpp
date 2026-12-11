/* Copyright (c) 2026 Percona LLC and/or its affiliates. All rights reserved.

   This program is free software; you can redistribute it and/or
   modify it under the terms of the GNU General Public License
   as published by the Free Software Foundation; version 2 of
   the License.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program; if not, write to the Free Software
   Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA */

#include "TlsTestServer.hpp"
#include "connect_address.hpp"
#include "core_error.hpp"
#include "kmippp.h"

#include <gtest/gtest.h>
#include <openssl/bio.h>
#include <openssl/err.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <future>
#include <memory>
#include <string>

using kmipclient::test::Loopback;
using kmipclient::test::TempDir;
using kmipclient::test::TestCert;
using kmipclient::test::TlsTestServer;

namespace
{

// Runs the TLS handshake with kmippp::context; returns "" when it connects,
// and the error otherwise.
std::string
connect_error (const std::string &host, const TlsTestServer &server, const TestCert &client, const std::string &ca_file,
               bool verify_peer, bool verify_hostname)
{
  try
    {
      kmippp::context ctx (host, server.port (), client.cert (), client.key (), ca_file, verify_peer, verify_hostname);
      return "";
    }
  catch (const kmippp::core_error &e)
    {
      return e.what ();
    }
}

// With the default verify_peer and verify_hostname.
std::string
connect_error (const std::string &host, const TlsTestServer &server, const TestCert &client, const std::string &ca_file)
{
  try
    {
      kmippp::context ctx (host, server.port (), client.cert (), client.key (), ca_file);
      return "";
    }
  catch (const kmippp::core_error &e)
    {
      return e.what ();
    }
}

// Lower case: OpenSSL 1.1.1 says "Hostname mismatch", 3.x "hostname".
bool
contains (std::string error, const std::string &text)
{
  std::transform (error.begin (), error.end (), error.begin (), [] (unsigned char ch) { return std::tolower (ch); });
  return error.find (text) != std::string::npos;
}

// Both checks report the CA error: the handshake with SSL_VERIFY_PEER, and
// the check after it.
const char *const untrusted = "unable to get local issuer certificate";

// Binds port on the IPv6 loopback without listening, so that no other
// process can answer there for a server on 127.0.0.1. Not valid when the
// port is taken there.
kmipclient::test::Socket
hold_ipv6_loopback_port (const std::string &port)
{
  kmipclient::test::Socket s (::socket (AF_INET6, SOCK_STREAM, 0));
  sockaddr_in6             addr{};
  addr.sin6_family           = AF_INET6;
  addr.sin6_addr.s6_addr[15] = 1; // ::1
  addr.sin6_port             = htons (static_cast<uint16_t> (std::stoi (port)));
  if (!s.valid () || ::bind (s.get (), reinterpret_cast<sockaddr *> (&addr), sizeof (addr)) != 0)
    {
      return kmipclient::test::Socket ();
    }
  return s;
}

// A BIO whose BIO_C_SET_CONNECT fails for the port (larg 1) and succeeds
// for the host (larg 0), as when OpenSSL runs out of memory.
long
refuse_port_ctrl (BIO *, int cmd, long larg, void *)
{
  return cmd == BIO_C_SET_CONNECT && larg == 1 ? 0 : 1;
}

} // namespace

TEST (KmipppTlsVerificationTest, ServerCertificateChecks)
{
  TempDir    dir;
  TestCert   ca (dir, "ca", "DNS:ca.example");
  TestCert   other_ca (dir, "other_ca", "DNS:other-ca.example");
  TestCert   client (dir, "client", "DNS:client.example", &ca);
  const bool ipv6 = kmipclient::test::ipv6_loopback_available ();

  const struct
  {
    const char *name;
    const char *server_san;
    const char *host;
    bool        trusted_ca;
    bool        verify_peer;
    bool        verify_hostname;
    const char *error; // nullptr: connects
    const char *sni;   // when it connects; "": none
  } cases[] = {
    { "signed by the CA", "IP:127.0.0.1", "127.0.0.1", true, true, false, nullptr, "" },
    { "other CA", "IP:127.0.0.1", "127.0.0.1", false, true, false, untrusted, "" },
    { "other CA, no peer check", "IP:127.0.0.1", "127.0.0.1", false, false, false, nullptr, "" },
    { "IP matches", "IP:127.0.0.1", "127.0.0.1", true, true, true, nullptr, "" },
    { "IP does not match", "DNS:kms.example", "127.0.0.1", true, true, true, "ip address mismatch", "" },
    { "IP does not match, no host check", "DNS:kms.example", "127.0.0.1", true, true, false, nullptr, "" },
    { "IPv6 matches", "IP:::1", "[::1]", true, true, true, nullptr, "" },
    { "IPv6 does not match", "DNS:kms.example", "[::1]", true, true, true, "ip address mismatch", "" },
    { "name matches", "DNS:localhost", "localhost", true, true, true, nullptr, "localhost" },
    { "name with a final dot matches", "DNS:localhost", "localhost.", true, true, true, nullptr, "localhost" },
    { "name does not match", "DNS:kms.example", "localhost", true, true, true, "hostname mismatch", "" },
    { "name does not match, no host check", "DNS:kms.example", "localhost", true, true, false, nullptr, "localhost" },
  };
  int n = 0;
  for (const auto &c : cases)
    {
      SCOPED_TRACE (c.name);
      const bool on_ipv6 = c.host[0] == '[';
      if (on_ipv6 && !ipv6)
        {
          continue; // no IPv6 loopback on this host
        }
      TestCert                  server_cert (dir, "server" + std::to_string (n++), c.server_san, &ca);
      std::promise<std::string> sni;
      TlsTestServer             server (
          server_cert,
          [&sni] (SSL *ssl)
            {
              const char *name = SSL_get_servername (ssl, TLSEXT_NAMETYPE_host_name);
              sni.set_value (name == nullptr ? "" : name);
            },
          std::chrono::seconds (5), on_ipv6 ? Loopback::IPv6 : Loopback::IPv4);
      const std::string error = connect_error (c.host, server, client, c.trusted_ca ? ca.cert () : other_ca.cert (),
                                               c.verify_peer, c.verify_hostname);
      if (c.error == nullptr)
        {
          EXPECT_EQ (error, "");
          auto sent = sni.get_future ();
          if (!error.empty ())
            {
              // no handshake: the server has no SNI to report
            }
          else if (sent.wait_for (std::chrono::seconds (5)) != std::future_status::ready)
            {
              ADD_FAILURE () << "the server did not complete the handshake";
            }
          else
            {
              EXPECT_EQ (sent.get (), c.sni);
            }
        }
      else
        {
          EXPECT_TRUE (contains (error, c.error)) << error;
        }
    }
}

// The five-argument constructor checks the certificate's CA but not its
// name.
TEST (KmipppTlsVerificationTest, DefaultsVerifyThePeerOnly)
{
  TempDir       dir;
  TestCert      ca (dir, "ca", "DNS:ca.example");
  TestCert      other_ca (dir, "other_ca", "DNS:other-ca.example");
  TestCert      client (dir, "client", "DNS:client.example", &ca);
  TestCert      server_cert (dir, "server", "DNS:kms.example", &ca);
  TlsTestServer server (server_cert);

  EXPECT_EQ (connect_error ("127.0.0.1", server, client, ca.cert ()), "");
  const std::string error = connect_error ("127.0.0.1", server, client, other_ca.cert ());
  EXPECT_TRUE (contains (error, untrusted)) << error;
}

// An IPv6 address without brackets is the server's address too: OpenSSL
// takes it only in brackets, and connected to the local host without them.
TEST (KmipppTlsVerificationTest, BareIpv6AddressIsTheServer)
{
  if (!kmipclient::test::ipv6_loopback_available ())
    {
      GTEST_SKIP () << "the host has no IPv6 loopback";
    }
  TempDir  dir;
  TestCert ca (dir, "ca", "DNS:ca.example");
  TestCert client (dir, "client", "DNS:client.example", &ca);
  TestCert server_cert (dir, "server", "IP:127.0.0.1,IP:::1", &ca);
  for (const char *host : { "::1", "[::1]" })
    {
      SCOPED_TRACE (host);
      for (int attempt = 1;; ++attempt)
        {
          TlsTestServer ipv4_server (server_cert);
          const auto    held = hold_ipv6_loopback_port (ipv4_server.port ());
          if (!held.valid ())
            {
              ASSERT_LT (attempt, 10) << "no port free on both loopback addresses";
              continue;
            }
          EXPECT_NE (connect_error (host, ipv4_server, client, ca.cert (), true, true), "");
          break;
        }
      TlsTestServer ipv6_server (server_cert, {}, std::chrono::seconds (5), Loopback::IPv6);
      EXPECT_EQ (connect_error (host, ipv6_server, client, ca.cert (), true, true), "");
    }
}

// OpenSSL's refusal of the host or port is an error, not a connection to
// the local host.
TEST (KmipppConnectAddressTest, RefusedHostOrPortIsAnError)
{
  std::unique_ptr<BIO_METHOD, decltype (&BIO_meth_free)> refuse_port (
      BIO_meth_new (BIO_get_new_index () | BIO_TYPE_SOURCE_SINK, "refuse port"), BIO_meth_free);
  ASSERT_TRUE (refuse_port);
  BIO_meth_set_ctrl (refuse_port.get (), refuse_port_ctrl);
  const struct
  {
    const char       *address;
    const BIO_METHOD *method;
    const char       *error;
  } cases[] = {
    { "::1", BIO_s_connect (), "bio_set_conn_hostname failed for '::1'" },
    { "[::1]", refuse_port.get (), "bio_set_conn_port failed for '5696'" },
    { "[::1]", BIO_s_connect (), "" },
  };
  for (const auto &c : cases)
    {
      SCOPED_TRACE (c.address);
      std::unique_ptr<BIO, decltype (&BIO_free)> bio (BIO_new (c.method), BIO_free);
      ASSERT_TRUE (bio);
      std::string error;
      try
        {
          kmippp::detail::set_connect_address (bio.get (), c.address, "5696");
        }
      catch (const kmippp::core_error &e)
        {
          error = e.what ();
        }
      if (*c.error == '\0')
        {
          EXPECT_EQ (error, "");
        }
      else
        {
          EXPECT_TRUE (contains (error, c.error)) << error;
        }
    }
  ERR_clear_error ();
}

// OpenSSL would read these as other hosts, or with a port.
TEST (KmipppTlsVerificationTest, InvalidHostIsRefused)
{
  TempDir  dir;
  TestCert client (dir, "client", "DNS:client.example");
  for (const char *host :
       { "", "127.1", "0x7f.0.0.1", "0177.0.0.1", "[::1", "::1]", "localhost:5696", "[localhost]", "." })
    {
      SCOPED_TRACE (host);
      try
        {
          kmippp::context ctx (host, "1", client.cert (), client.key (), client.cert ());
          ADD_FAILURE () << "no error";
        }
      catch (const kmippp::core_error &e)
        {
          EXPECT_TRUE (contains (e.what (), "is not a host name or an ip address")) << e.what ();
        }
    }
  try
    {
      kmippp::context ctx (std::string ("localhost\0other.example", 23), "1", client.cert (), client.key (),
                           client.cert ());
      ADD_FAILURE () << "no error for an embedded NUL byte";
    }
  catch (const kmippp::core_error &e)
    {
      EXPECT_TRUE (contains (e.what (), "contains a nul byte")) << e.what ();
    }
}

// An error left in this thread's OpenSSL error queue is not reported as the
// constructor's.
TEST (KmipppTlsVerificationTest, EarlierOpenSslErrorIsNotReported)
{
  TempDir           dir;
  TestCert          client (dir, "client", "DNS:client.example");
  const std::string not_pem = (dir.path () / "not.pem").string ();
  BIO              *file    = BIO_new_file (not_pem.c_str (), "w");
  ASSERT_NE (file, nullptr);
  BIO_puts (file, "not a certificate\n");
  BIO_free (file);

  BIO_free (BIO_new_file ((dir.path () / "missing.pem").string ().c_str (), "r")); // queues an error
  try
    {
      kmippp::context ctx ("127.0.0.1", "1", not_pem, client.key (), client.cert ());
      ADD_FAILURE () << "no error";
    }
  catch (const kmippp::core_error &e)
    {
      EXPECT_TRUE (contains (e.what (), "pem routines")) << e.what ();
    }
  ERR_clear_error ();
}

// The port is a decimal number from 1 to 65535, leading zeros allowed; the
// first cases are the server's port, which connects.
TEST (KmipppTlsVerificationTest, InvalidPortIsRefused)
{
  TempDir       dir;
  TestCert      ca (dir, "ca", "DNS:ca.example");
  TestCert      client (dir, "client", "DNS:client.example", &ca);
  TestCert      server_cert (dir, "server", "IP:127.0.0.1", &ca);
  TlsTestServer server (server_cert);
  const char   *not_a_port = "is not a number from 1 to 65535";
  const struct
  {
    std::string port;
    const char *error;
  } cases[] = {
    { server.port (), "" },
    { "000" + server.port (), "" },
    { "", not_a_port },
    { "0", not_a_port },
    { "00000", not_a_port },
    { "65536", not_a_port },
    { "0065536", not_a_port },
    { "71232", not_a_port },
    { "-1", not_a_port },
    { "+5696", not_a_port },
    { " 5696", not_a_port },
    { "5696 ", not_a_port },
    { "kmip", not_a_port },
    { std::string ("5696\0x", 6), "contains a nul byte" },
  };
  for (const auto &c : cases)
    {
      SCOPED_TRACE ("port '" + c.port + "'");
      std::string error;
      try
        {
          kmippp::context ctx ("127.0.0.1", c.port, client.cert (), client.key (), ca.cert ());
        }
      catch (const kmippp::core_error &e)
        {
          error = e.what ();
        }
      if (*c.error == '\0')
        {
          EXPECT_EQ (error, "");
        }
      else
        {
          EXPECT_TRUE (contains (error, c.error)) << error;
        }
    }
}

TEST (KmipppTlsVerificationTest, HostnameCheckRequiresPeerCheck)
{
  TempDir  dir;
  TestCert client (dir, "client", "DNS:client.example");
  try
    {
      kmippp::context ctx ("127.0.0.1", "1", client.cert (), client.key (), client.cert (), false, true);
      FAIL () << "no error";
    }
  catch (const kmippp::core_error &e)
    {
      EXPECT_STREQ (e.what (), "TLS hostname verification requires TLS peer verification");
    }
}
