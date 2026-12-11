
#include "kmippp.h"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <stdio.h>

#include <algorithm>
#include <memory>
#include <stdexcept>

#ifdef _WIN32
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

#include "connect_address.hpp"
#include "core_error.hpp"
#include "kmip.h"
#include "kmip_bio.h"
#include "kmip_locate.h"

namespace kmippp
{

namespace
{

// The server host in the two forms the constructor needs; as in
// kmipclient's NetClientOpenSSL.
struct server_host
{
  // For SNI and the certificate check: a DNS name, without a final dot, or
  // an IP address.
  std::string name;
  // For BIO_set_conn_hostname(): an IPv6 address (and its zone ID) in
  // brackets, so that OpenSSL does not read its last part as a port.
  std::string address;
  // An IP address is checked against an IP SAN, and no SNI is sent.
  bool        is_ip;
};

// Letters, digits, '-', '.' and '_'.
bool
is_host_name (const std::string &name)
{
  return !name.empty ()
         && std::all_of (name.begin (), name.end (),
                         [] (char c)
                           {
                             return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                                    || c == '-' || c == '.' || c == '_';
                           });
}

// Whether the dotted IPv4 address from position start of name has an octet
// with a leading zero, such as "010", which systems read differently.
bool
has_leading_zero_octet (const std::string &name, std::size_t start)
{
  for (std::size_t octet = start; octet < name.size ();)
    {
      std::size_t end = name.find ('.', octet);
      if (end == std::string::npos)
        {
          end = name.size ();
        }
      if (end - octet > 1 && name[octet] == '0')
        {
          return true;
        }
      octet = end + 1;
    }
  return false;
}

bool
is_ipv6_address (const std::string &name)
{
  in6_addr addr{};
  if (inet_pton (AF_INET6, name.c_str (), &addr) != 1)
    {
      return false;
    }
  const std::size_t ipv4 = name.rfind (':') + 1;
  return name.find ('.', ipv4) == std::string::npos || !has_leading_zero_octet (name, ipv4);
}

// Whether the socket layer reads name as an IPv4 address: getaddrinfo()
// also takes "0177.0.0.1", "0x7f.0.0.1" and "127.1".
bool
is_numeric_ipv4 (const std::string &name)
{
  BIO_sock_init (); // WSAStartup() on Windows
  addrinfo hints{};
  hints.ai_family  = AF_INET;
  hints.ai_flags   = AI_NUMERICHOST;
  addrinfo *result = nullptr;
  if (getaddrinfo (name.c_str (), nullptr, &hints, &result) != 0)
    {
      return false;
    }
  freeaddrinfo (result);
  return true;
}

// No DNS name is only digits and dots (RFC 3696, section 2).
bool
is_digits_and_dots (const std::string &name)
{
  return std::all_of (name.begin (), name.end (), [] (char c) { return (c >= '0' && c <= '9') || c == '.'; });
}

// Four decimal octets without leading zeros.
bool
is_dotted_quad (const std::string &name)
{
  in_addr addr{};
  return inet_pton (AF_INET, name.c_str (), &addr) == 1 && !has_leading_zero_octet (name, 0);
}

// A DNS name or an IP address; an IPv6 address may be in brackets and have
// a zone ID ("fe80::1%eth0"), which only the socket uses. Throws for
// anything else, which OpenSSL would parse as "host:port" or replace with
// the local host.
server_host
parse_server_host (const std::string &host)
{
  const std::string shown = "KMIP server host '" + std::string (host.c_str ()) + "'";
  if (host.find ('\0') != std::string::npos)
    {
      throw core_error (shown + " contains a NUL byte");
    }
  const bool        bracketed = host.size () >= 2 && host.front () == '[' && host.back () == ']';
  const std::string inner     = bracketed ? host.substr (1, host.size () - 2) : host;
  const std::size_t percent   = inner.find ('%');
  const bool        has_zone  = percent != std::string::npos;
  const std::string name      = inner.substr (0, percent);
  const bool        ipv6      = is_ipv6_address (name) && (!has_zone || is_host_name (inner.substr (percent + 1)));
  const bool        ipv4      = is_dotted_quad (name);
  const bool        looks_like_ipv4 = is_numeric_ipv4 (name) || is_digits_and_dots (name);
  // A final dot (a fully qualified name) is not sent as SNI or checked.
  const std::string dns_name = name.size () > 1 && name.back () == '.' ? name.substr (0, name.size () - 1) : name;
  const bool        valid
      = ipv6 || (!bracketed && !has_zone && is_host_name (name) && dns_name != "." && (ipv4 || !looks_like_ipv4));
  if (!valid)
    {
      throw core_error (shown
                        + " is not a host name or an IP address (an IPv6 address may be in brackets; the port is a "
                          "separate parameter)");
    }
  if (ipv6)
    {
      return { name, "[" + inner + "]", true };
    }
  return { ipv4 ? name : dns_name, name, ipv4 };
}

// Throws unless port is a decimal number from 1 to 65535, leading zeros
// allowed. OpenSSL passes the port to getaddrinfo(), which also takes
// service names and, on glibc, numbers above 65535.
void
check_server_port (const std::string &port)
{
  const std::string shown = "KMIP server port '" + std::string (port.c_str ()) + "'";
  if (port.find ('\0') != std::string::npos)
    {
      throw core_error (shown + " contains a NUL byte");
    }
  const bool digits
      = !port.empty () && std::all_of (port.begin (), port.end (), [] (unsigned char c) { return c >= '0' && c <= '9'; });
  const std::size_t   first = digits ? port.find_first_not_of ('0') : std::string::npos;
  const bool          short_enough = first != std::string::npos && port.size () - first <= 5;
  const unsigned long value        = short_enough ? std::stoul (port.substr (first)) : 0;
  if (value == 0 || value > 65535)
    {
      throw core_error (shown + " is not a number from 1 to 65535");
    }
}

} // namespace

namespace detail
{

void
set_connect_address (BIO *bio, const std::string &address, const std::string &port)
{
  if (BIO_set_conn_hostname (bio, address.c_str ()) != 1)
    {
      core_error::raise_with_error_string ("BIO_set_conn_hostname failed for '" + address + "'");
    }
  if (BIO_set_conn_port (bio, port.c_str ()) != 1)
    {
      core_error::raise_with_error_string ("BIO_set_conn_port failed for '" + port + "'");
    }
}

} // namespace detail

context::context (std::string server_address, std::string server_port, std::string client_cert_fn,
                  std::string client_key_fn, std::string ca_cert_fn, bool verify_peer, bool verify_hostname)
{
  if (verify_hostname && !verify_peer)
    {
      throw core_error ("TLS hostname verification requires TLS peer verification");
    }
  const server_host host = parse_server_host (server_address);
  check_server_port (server_port);

  // An error left in this thread's queue would be reported as ours.
  ERR_clear_error ();

  // Freed here on every error, also when building the message throws.
  std::unique_ptr<SSL_CTX, decltype (&SSL_CTX_free)> ctx (SSL_CTX_new (SSLv23_method ()), SSL_CTX_free);
  if (SSL_CTX_use_certificate_file (ctx.get (), client_cert_fn.c_str (), SSL_FILETYPE_PEM) != 1)
    {
      core_error::raise_with_error_string ("Loading the client certificate failed");
    }
  if (SSL_CTX_use_PrivateKey_file (ctx.get (), client_key_fn.c_str (), SSL_FILETYPE_PEM) != 1)
    {
      core_error::raise_with_error_string ("Loading the client key failed");
    }
  if (SSL_CTX_load_verify_locations (ctx.get (), ca_cert_fn.c_str (), nullptr) != 1)
    {
      core_error::raise_with_error_string ("Loading the CA certificate failed");
    }
  SSL_CTX_set_verify (ctx.get (), verify_peer ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, nullptr);

  std::unique_ptr<BIO, decltype (&BIO_free_all)> bio (BIO_new_ssl_connect (ctx.get ()), BIO_free_all);
  if (!bio)
    {
      core_error::raise_with_error_string ("BIO_new_ssl_connect failed");
    }

  SSL *ssl = nullptr;
  BIO_get_ssl (bio.get (), &ssl);
  SSL_set_mode (ssl, SSL_MODE_AUTO_RETRY);

  if (!host.is_ip && SSL_set_tlsext_host_name (ssl, host.name.c_str ()) != 1)
    {
      core_error::raise_with_error_string ("Setting the TLS server name failed");
    }
  if (verify_hostname)
    {
      X509_VERIFY_PARAM *param = SSL_get0_param (ssl);
      X509_VERIFY_PARAM_set_hostflags (param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
      const int set = host.is_ip ? X509_VERIFY_PARAM_set1_ip_asc (param, host.name.c_str ())
                                 : X509_VERIFY_PARAM_set1_host (param, host.name.c_str (), 0);
      if (set != 1)
        {
          core_error::raise_with_error_string ("Setting the TLS host name to verify failed");
        }
    }

  detail::set_connect_address (bio.get (), host.address, server_port);
  if (BIO_do_connect (bio.get ()) != 1)
    {
      std::string message       = "BIO_do_connect failed";
      const long  verify_result = SSL_get_verify_result (ssl);
      if (verify_peer && verify_result != X509_V_OK)
        {
          message += " (certificate verification: ";
          message += X509_verify_cert_error_string (verify_result);
          message += ")";
        }
      core_error::raise_with_error_string (message);
    }

  if (verify_peer)
    {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
      const bool has_peer_cert = SSL_get0_peer_certificate (ssl) != nullptr;
#else
      X509      *peer_cert     = SSL_get_peer_certificate (ssl);
      const bool has_peer_cert = peer_cert != nullptr;
      X509_free (peer_cert);
#endif
      const long verify_result = SSL_get_verify_result (ssl);
      if (!has_peer_cert || verify_result != X509_V_OK)
        {
          throw core_error (
              std::string ("TLS peer verification failed: ")
              + (has_peer_cert ? X509_verify_cert_error_string (verify_result) : "no server certificate"));
        }
    }

  ctx_ = ctx.release ();
  bio_ = bio.release ();
}

context::~context ()
{
  BIO_free_all (bio_);
  SSL_CTX_free (ctx_);
}

context::id_t
context::op_create (context::name_t name, context::name_t group)
{
  Attribute a[5];
  for (int i = 0; i < 5; i++)
    {
      kmip_init_attribute (&a[i]);
    }

  enum cryptographic_algorithm algorithm = KMIP_CRYPTOALG_AES;
  a[0].type                              = KMIP_ATTR_CRYPTOGRAPHIC_ALGORITHM;
  a[0].value                             = &algorithm;

  int32 length = 256;
  a[1].type    = KMIP_ATTR_CRYPTOGRAPHIC_LENGTH;
  a[1].value   = &length;

  int32 mask = KMIP_CRYPTOMASK_ENCRYPT | KMIP_CRYPTOMASK_DECRYPT;
  a[2].type  = KMIP_ATTR_CRYPTOGRAPHIC_USAGE_MASK;
  a[2].value = &mask;

  Name       ts;
  TextString ts2 = { 0, 0 };
  ts2.value      = const_cast<char *> (name.c_str ());
  ts2.size       = kmip_strnlen_s (ts2.value, 250);
  ts.value       = &ts2;
  ts.type        = KMIP_NAME_UNINTERPRETED_TEXT_STRING;
  a[3].type      = KMIP_ATTR_NAME;
  a[3].value     = &ts;

  TextString gs2 = { 0, 0 };
  gs2.value      = const_cast<char *> (group.c_str ());
  gs2.size       = kmip_strnlen_s (gs2.value, 250);
  a[4].type      = KMIP_ATTR_OBJECT_GROUP;
  a[4].value     = &gs2;

  TemplateAttribute ta = { 0 };
  ta.attributes        = a;
  ta.attribute_count   = ARRAY_LENGTH (a);

  int   id_max_len = 64;
  char *idp        = nullptr;
  int   result     = kmip_bio_create_symmetric_key (bio_, &ta, &idp, &id_max_len);

  std::string ret;
  if (idp != nullptr)
    {
      ret = std::string (idp, id_max_len);
      free (idp);
    }

  if (result != 0)
    {
      return "";
    }

  return ret;
}

context::id_t
context::op_register (context::name_t name, name_t group, key_t key)
{
  int attr_count;

  group.empty()? attr_count = 4 : attr_count = 5;

  Attribute a[attr_count];
  for (int i = 0; i < attr_count; i++)
    {
      kmip_init_attribute (&a[i]);
    }

  enum cryptographic_algorithm algorithm = KMIP_CRYPTOALG_AES;
  a[0].type                              = KMIP_ATTR_CRYPTOGRAPHIC_ALGORITHM;
  a[0].value                             = &algorithm;

  int32 length = key.size() * 8;
  a[1].type    = KMIP_ATTR_CRYPTOGRAPHIC_LENGTH;
  a[1].value   = &length;

  int32 mask = KMIP_CRYPTOMASK_ENCRYPT | KMIP_CRYPTOMASK_DECRYPT;
  a[2].type  = KMIP_ATTR_CRYPTOGRAPHIC_USAGE_MASK;
  a[2].value = &mask;

  Name       ts;
  TextString ts2 = { 0, 0 };
  ts2.value      = const_cast<char *> (name.c_str ());
  ts2.size       = kmip_strnlen_s (ts2.value, 250);
  ts.value       = &ts2;
  ts.type        = KMIP_NAME_UNINTERPRETED_TEXT_STRING;
  a[3].type      = KMIP_ATTR_NAME;
  a[3].value     = &ts;

  if (attr_count == 5)
   {
     TextString gs2 = { 0, 0 };
     gs2.value      = const_cast<char *> (group.c_str ());
     gs2.size       = kmip_strnlen_s (gs2.value, 250);
     a[4].type      = KMIP_ATTR_OBJECT_GROUP;
     a[4].value     = &gs2;
   }

  TemplateAttribute ta = { 0 };
  ta.attributes        = a;
  ta.attribute_count   = attr_count;

  int   id_max_len = 64;
  char *idp        = nullptr;
  int   result = kmip_bio_register_symmetric_key (bio_, &ta, reinterpret_cast<char *> (key.data ()), key.size (), &idp,
                                                  &id_max_len);

  std::string ret;
  if (idp != nullptr)
    {
      ret = std::string (idp, id_max_len);
      free (idp);
    }

  if (result != 0)
    {
      return "";
    }

  return ret;
}

context::key_t
context::op_get (context::id_t id)
{

  int   key_len = 0;
  char *keyp    = nullptr;
  int   result  = kmip_bio_get_symmetric_key (bio_, const_cast<char *> (id.c_str ()), id.length (), &keyp, &key_len);

  key_t key (key_len);
  if (keyp != nullptr)
    {
      memcpy (key.data (), keyp, key_len);
      free (keyp);
    }

  if (result != 0)
    {
      return {};
    }

  return key;
}

bool
context::op_activate (context::id_t id)
{
  int result = kmip_bio_activate_symmetric_key (bio_, const_cast<char *> (id.c_str ()), id.length ());
  if (result != KMIP_OK)
    {
      return false;
    }
  return true;
}

bool
context::op_destroy (context::id_t id)
{

  int   key_len = 0;
  char *keyp    = nullptr;
  int   result  = kmip_bio_destroy_symmetric_key (bio_, const_cast<char *> (id.c_str ()), id.length ());

  return result == KMIP_OK;
}

context::name_t
context::op_get_name_attr (context::id_t id)
{

  int   key_len = 0;
  char *keyp    = nullptr;
  int   result  = kmip_bio_get_name_attribute (bio_, const_cast<char *> (id.c_str ()), id.length (), &keyp, &key_len);

  name_t key;
  if (keyp != nullptr)
    {
      key = keyp;
      free (keyp);
    }

  if (result != 0)
    {
      return {};
    }

  return key;
}

context::ids_t
context::op_locate (context::name_t name)
{
  Attribute a[3];
  for (int i = 0; i < 3; i++)
    {
      kmip_init_attribute (&a[i]);
    }
  object_type loctype = KMIP_OBJTYPE_SYMMETRIC_KEY;
  a[0].type           = KMIP_ATTR_OBJECT_TYPE;
  a[0].value          = &loctype;

  Name       ts;
  TextString ts2 = { 0, 0 };
  ts2.value      = const_cast<char *> (name.c_str ());
  ts2.size       = kmip_strnlen_s (ts2.value, 250);
  ts.value       = &ts2;
  ts.type        = KMIP_NAME_UNINTERPRETED_TEXT_STRING;
  a[1].type      = KMIP_ATTR_NAME;
  a[1].value     = &ts;

  int   upto = 0;
  int   all  = 1; // TMP
  ids_t ret;

  LocateResponse locate_result;

  while (upto < all)
    {
      // 16 is hard coded: seems like the most vault supports?
      int result = kmip_bio_locate (bio_, a, 2, &locate_result, 16, upto);

      if (result != 0)
        {
          return {};
        }

      for (int i = 0; i < locate_result.ids_size; ++i)
        {
          ret.push_back (locate_result.ids[i]);
        }
      if (locate_result.located_items != 0)
        {
          all = locate_result.located_items; // shouldn't change after its != 1
        }
      else
        {
          // Dummy server sometimes returns 0 for located_items
          all += locate_result.ids_size;
          if (locate_result.ids_size == 0)
            {
              --all;
            }
        }
      upto += locate_result.ids_size;
    }

  return ret;
}

context::ids_t
context::op_locate_by_group (context::name_t group)
{
  Attribute a[2];
  for (int i = 0; i < 2; i++)
    {
      kmip_init_attribute (&a[i]);
    }

  object_type loctype = KMIP_OBJTYPE_SYMMETRIC_KEY;
  a[0].type           = KMIP_ATTR_OBJECT_TYPE;
  a[0].value          = &loctype;

  TextString ts2 = { 0, 0 };
  ts2.value      = const_cast<char *> (group.c_str ());
  ts2.size       = kmip_strnlen_s (ts2.value, 250);
  a[1].type      = KMIP_ATTR_OBJECT_GROUP;
  a[1].value     = &ts2;

  TemplateAttribute ta = { 0 };
  ta.attributes        = a;
  ta.attribute_count   = ARRAY_LENGTH (a);

  int   upto = 0;
  int   all  = 1; // TMP
  ids_t ret;

  LocateResponse locate_result;

  while (upto < all)
    {
      int result = kmip_bio_locate (bio_, a, 2, &locate_result, 16, upto);

      if (result != 0)
        {
          return {};
        }

      for (int i = 0; i < locate_result.ids_size; ++i)
        {
          ret.push_back (locate_result.ids[i]);
        }
      if (locate_result.located_items != 0)
        {
          all = locate_result.located_items; // shouldn't change after its != 1
        }
      else
        {
          // Dummy server sometimes returns 0 for located_items
          all += locate_result.ids_size;
          if (locate_result.ids_size == 0)
            {
              --all;
            }
        }
      upto += locate_result.ids_size;
    }

  return ret;
}

context::ids_t
context::op_locate_secrets_by_group (context::name_t group)
{
  Attribute a[2];
  for (int i = 0; i < 2; i++)
    {
      kmip_init_attribute (&a[i]);
    }

  object_type loctype = KMIP_OBJTYPE_SECRET_DATA;
  a[0].type           = KMIP_ATTR_OBJECT_TYPE;
  a[0].value          = &loctype;

  TextString ts2 = { 0, 0 };
  ts2.value      = const_cast<char *> (group.c_str ());
  ts2.size       = kmip_strnlen_s (ts2.value, 250);
  a[1].type      = KMIP_ATTR_OBJECT_GROUP;
  a[1].value     = &ts2;

  TemplateAttribute ta = { 0 };
  ta.attributes        = a;
  ta.attribute_count   = ARRAY_LENGTH (a);

  int   upto = 0;
  int   all  = 1; // TMP
  ids_t ret;

  LocateResponse locate_result;

  while (upto < all)
    {
      int result = kmip_bio_locate (bio_, a, 2, &locate_result, 16, upto);

      if (result != 0)
        {
          return {};
        }

      for (int i = 0; i < locate_result.ids_size; ++i)
        {
          ret.push_back (locate_result.ids[i]);
        }
      if (locate_result.located_items != 0)
        {
          all = locate_result.located_items; // shouldn't change after its != 1
        }
      else
        {
          // Dummy server sometimes returns 0 for located_items
          all += locate_result.ids_size;
          if (locate_result.ids_size == 0)
            {
              --all;
            }
        }
      upto += locate_result.ids_size;
    }

  return ret;
}

context::ids_t
context::op_all ()
{
  Attribute a[1];
  for (int i = 0; i < 1; i++)
    {
      kmip_init_attribute (&a[i]);
    }

  object_type loctype = KMIP_OBJTYPE_SYMMETRIC_KEY;
  a[0].type           = KMIP_ATTR_OBJECT_TYPE;
  a[0].value          = &loctype;

  LocateResponse locate_result;

  int   upto = 0;
  int   all  = 1; // TMP
  ids_t ret;

  while (upto < all)
    {
      int result = kmip_bio_locate (bio_, a, 1, &locate_result, 16, upto);

      if (result != 0)
        {
          return {};
        }

      for (int i = 0; i < locate_result.ids_size; ++i)
        {
          ret.push_back (locate_result.ids[i]);
        }
      if (locate_result.located_items != 0)
        {
          all = locate_result.located_items; // shouldn't change after its != 1
        }
      else
        {
          // Dummy server sometimes returns 0 for located_items
          all += locate_result.ids_size;
          if (locate_result.ids_size == 0)
            {
              --all;
            }
        }
      upto += locate_result.ids_size;
    }

  return ret;
}

context::ids_t
context::op_all_secrets ()
{
  Attribute a[1];
  for (int i = 0; i < 1; i++)
    {
      kmip_init_attribute (&a[i]);
    }

  object_type loctype = KMIP_OBJTYPE_SECRET_DATA;
  a[0].type           = KMIP_ATTR_OBJECT_TYPE;
  a[0].value          = &loctype;

  LocateResponse locate_result;

  int   upto = 0;
  int   all  = 1; // TMP
  ids_t ret;

  while (upto < all)
    {
      int result = kmip_bio_locate (bio_, a, 1, &locate_result, 16, upto);

      if (result != 0)
        {
          return {};
        }

      for (int i = 0; i < locate_result.ids_size; ++i)
        {
          ret.push_back (locate_result.ids[i]);
        }
      if (locate_result.located_items != 0)
        {
          all = locate_result.located_items; // shouldn't change after its != 1
        }
      else
        {
          // Dummy server sometimes returns 0 for located_items
          all += locate_result.ids_size;
          if (locate_result.ids_size == 0)
            {
              --all;
            }
        }
      upto += locate_result.ids_size;
    }

  return ret;
}

bool
context::op_revoke (id_t id, int reason, name_t message, time_t occurrence_time)
{
  if (reason < 0)
    return false;
  const enum revocation_reason_type reason_enum = static_cast<revocation_reason_type> (reason);
  int                               result      = kmip_bio_revoke (bio_, const_cast<char *> (id.c_str ()), id.length (),
                                                                   const_cast<char *> (message.c_str ()), message.length (), reason_enum, occurrence_time);
  return (result == KMIP_OK) ;
}

context::id_t
context::op_register_secret (name_t name, name_t group, name_t secret, int secret_type)
{
  int attr_count;
  group.empty () ? attr_count = 2 : attr_count = 3;

  Attribute a[attr_count];
  for (int i = 0; i < attr_count; i++)
  {
    kmip_init_attribute (&a[i]);
  }

  int32 mask = KMIP_CRYPTOMASK_DERIVE_KEY | KMIP_CRYPTOMASK_EXPORT;
  a[0].type  = KMIP_ATTR_CRYPTOGRAPHIC_USAGE_MASK;
  a[0].value = &mask;

  Name       ts;
  TextString ts2 = { 0, 0 };
  ts2.value      = const_cast<char *> (name.c_str ());
  ts2.size       = kmip_strnlen_s (ts2.value, 250);
  ts.value       = &ts2;
  ts.type        = KMIP_NAME_UNINTERPRETED_TEXT_STRING;
  a[1].type      = KMIP_ATTR_NAME;
  a[1].value     = &ts;

if (attr_count == 3 )
  {
    TextString gs2 = { 0, 0 };
    gs2.value      = const_cast<char *> (group.c_str ());
    gs2.size       = kmip_strnlen_s (gs2.value, 250);
    a[2].type      = KMIP_ATTR_OBJECT_GROUP;
    a[2].value     = &gs2;
  }

  TemplateAttribute ta = { 0 };
  ta.attributes        = a;
  ta.attribute_count   = attr_count;

  int   id_max_len = 64;
  char *idp        = nullptr;

  secret_data_type sdt = static_cast<secret_data_type> (secret_type);

  int result = kmip_bio_register_secret (bio_, &ta, reinterpret_cast<char *> (secret.data ()), secret.size (), &idp,
                                         &id_max_len, sdt);

  id_t ret;
  if (idp != nullptr)
  {
    ret = id_t (idp, id_max_len);
    free (idp);
  }

  return result == 0 ? ret : id_t("");
}

context::name_t
context::op_get_secret (id_t id)
{
  int   secret_len = 0;
  char *secret_p   = nullptr;
  int   result     = kmip_bio_get_secret (bio_, const_cast<char *> (id.c_str ()), id.length (), &secret_p, &secret_len);

  name_t secret;
  if (secret_p != nullptr)
  {
    secret = name_t (secret_p, secret_len);
    free (secret_p);
  }

  return result == 0 ? secret : name_t();
}

std::string
context::get_last_result ()
{
  char *bp;
  size_t size;

  const LastResult *lr = kmip_get_last_result();
  FILE             *mem_stream = open_memstream (&bp, &size);
  fprintf(mem_stream, "Message: %s\nOperation: ",lr->result_message);
  fflush (mem_stream);
  kmip_print_operation_enum (mem_stream, lr->operation);
  fflush (mem_stream);
  fprintf(mem_stream, "; Result status: ");
  fflush (mem_stream);
  kmip_print_result_status_enum (mem_stream, lr->result_status);
  fflush (mem_stream);
  fprintf(mem_stream, "; Result reason: ");
  fflush (mem_stream);
  kmip_print_result_reason_enum (mem_stream, lr->result_reason);
  fclose (mem_stream);
  std::string res {bp, size};
  free (bp);
  kmip_clear_last_result ();
  return res;
}
}
