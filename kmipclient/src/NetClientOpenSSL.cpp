/* Copyright (c) 2025 Percona LLC and/or its affiliates. All rights reserved.
 *
 * This file is dual licensed under the terms of the Apache 2.0 License and
 * the BSD 3-Clause License. See the LICENSE file in the root of this
 * repository for more information.
 */

#include "kmipclient/NetClientOpenSSL.hpp"

#include "BioDeadline.hpp"
#include "kmipclient/KmipIOException.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstddef>
#include <cstring>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <optional>
#include <sstream>

#ifdef _WIN32
  #include <winsock2.h>
  #include <ws2tcpip.h>
#else
  #include <arpa/inet.h>
  #include <csignal>
  #include <netdb.h>
  #include <netinet/in.h>
  #include <poll.h>
  #include <pthread.h>
  #include <sys/socket.h>
#endif

namespace kmipclient {

#if !defined(_WIN32) && !defined(SO_NOSIGPIPE)
  // Blocks SIGPIPE in this thread while it exists, unless it is blocked
  // already. Linux raises SIGPIPE in the thread whose write() fails with
  // EPIPE; blocked, the write only fails. A SIGPIPE raised meanwhile is
  // discarded.
  class BlockSigpipe {
  public:
    BlockSigpipe() {
      sigset_t old_mask;
      blocked_ = pthread_sigmask(SIG_BLOCK, &sigpipe_set(), &old_mask) == 0 &&
                 sigismember(&old_mask, SIGPIPE) == 0;
    }
    ~BlockSigpipe() {
      if (!blocked_) {
        return;
      }
      const int saved_errno = errno;
      // sigtimedwait() is a cancellation point; a cancellation acted on in
      // this destructor, which is noexcept, would end the process.
      int old_cancel_state = 0;
      pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &old_cancel_state);
      const timespec no_wait{};
      for (;;) {
        const int sig = sigtimedwait(&sigpipe_set(), nullptr, &no_wait);
        if (sig != SIGPIPE && !(sig == -1 && errno == EINTR)) {
          break;
        }
      }
      pthread_sigmask(SIG_UNBLOCK, &sigpipe_set(), nullptr);
      pthread_setcancelstate(old_cancel_state, nullptr);
      errno = saved_errno;
    }
    BlockSigpipe(const BlockSigpipe &) = delete;
    BlockSigpipe &operator=(const BlockSigpipe &) = delete;

  private:
    static const sigset_t &sigpipe_set() {
      static const sigset_t set = [] {
        sigset_t s;
        sigemptyset(&s);
        sigaddset(&s, SIGPIPE);
        return s;
      }();
      return set;
    }

    bool blocked_ = false;
  };
#else
  // Windows has no SIGPIPE; elsewhere connect() sets SO_NOSIGPIPE.
  class BlockSigpipe {
  public:
    BlockSigpipe() {}
  };
#endif

  // Replaces get_openssl_error using Queue
  static std::string getOpenSslError() {
    std::ostringstream oss;
    unsigned long err;
    while ((err = ERR_get_error()) != 0) {
      char buf[256];
      ERR_error_string_n(err, buf, sizeof(buf));
      oss << buf << "; ";
    }
    std::string errStr = oss.str();
    if (errStr.empty()) {
      return "Unknown OpenSSL error";
    }
    return errStr;
  }

#ifdef _WIN32
  static int last_socket_error() {
    return WSAGetLastError();
  }
  static std::string socket_error_string(int err) {
    char buf[256] = {};
    const DWORD len = FormatMessageA(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr,
        static_cast<DWORD>(err),
        0,
        buf,
        sizeof(buf),
        nullptr
    );
    std::string msg(buf, len);
    while (!msg.empty() &&
           (msg.back() == '\r' || msg.back() == '\n' || msg.back() == ' ')) {
      msg.pop_back();
    }
    if (msg.empty()) {
      return "Winsock error " + std::to_string(err);
    }
    return msg;
  }
#else
  static int last_socket_error() {
    return errno;
  }
  static std::string socket_error_string(int err) {
    return strerror(err);
  }
#endif

  static std::string timeoutMessage(const char *op, int timeout_ms) {
    std::ostringstream oss;
    oss << "KMIP " << op << " timed out after " << timeout_ms << "ms";
    return oss.str();
  }

  // TLS_method() was introduced in OpenSSL 1.1.0.
  // Older builds (OpenSSL < 1.1.0) use the SSLv23_method() alias.
  static const SSL_METHOD *get_tls_client_method() {
#if OPENSSL_VERSION_NUMBER < 0x10100000L || defined(LIBRESSL_VERSION_NUMBER)
    return SSLv23_method();
#else
    return TLS_method();
#endif
  }

  // SSL_get0_peer_certificate() (borrowed ref, no X509_free needed) was
  // introduced in OpenSSL 3.0.  OpenSSL 1.0.x and 1.1.x — including the
  // OpenSSL 1.1.1 shipped with Oracle Linux 8 — only have
  // SSL_get_peer_certificate() which bumps the refcount and requires X509_free.
  static X509 *get_peer_certificate(SSL *ssl) {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L && !defined(LIBRESSL_VERSION_NUMBER)
    return SSL_get0_peer_certificate(ssl);
#else
    return SSL_get_peer_certificate(ssl);
#endif
  }

  static void configure_tls_verification(
      SSL_CTX *ctx,
      SSL *ssl,
      const std::string &host,
      bool host_is_ip,
      const NetClient::TlsVerificationOptions &options
  ) {
    if (options.hostname_verification && !options.peer_verification) {
      throw KmipIOException(
          kmipcore::KMIP_IO_FAILURE,
          "TLS hostname verification requires TLS peer verification to be "
          "enabled"
      );
    }

    SSL_CTX_set_verify(
        ctx,
        options.peer_verification ? SSL_VERIFY_PEER : SSL_VERIFY_NONE,
        nullptr
    );

    if (host.empty()) {
      // The context-level call passes no SSL and no host on purpose. For a
      // connection, connect() has already refused an empty host; this keeps
      // a requested host name check from being skipped silently.
      if (ssl != nullptr && options.hostname_verification) {
        throw KmipIOException(
            kmipcore::KMIP_IO_FAILURE,
            "TLS hostname verification requested, but no host name was given"
        );
      }
      return;
    }

    if (!host_is_ip) {
      if (SSL_set_tlsext_host_name(ssl, host.c_str()) != 1) {
        throw KmipIOException(
            kmipcore::KMIP_IO_FAILURE,
            "Failed to configure TLS SNI for host '" + host +
                "': " + getOpenSslError()
        );
      }
    }

    if (!options.peer_verification || !options.hostname_verification) {
      return;
    }

    if (host_is_ip) {
      // For IP-literal hosts, check IP SANs in the server certificate.
      // SNI is not applicable to IP addresses.
      // Use X509_VERIFY_PARAM_set1_ip_asc so OpenSSL compares the connecting
      // IP against iPAddress SAN entries. Connections to servers whose
      // certificates carry no matching IP SAN will fail; use
      // hostname_verification=false to suppress this check (e.g. dev/lab
      // environments that issue certs for a DNS name but are reached by IP).
      X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
      if (X509_VERIFY_PARAM_set1_ip_asc(param, host.c_str()) != 1) {
        throw KmipIOException(
            kmipcore::KMIP_IO_FAILURE,
            "Failed to configure TLS IP verification for '" + host +
                "': " + getOpenSslError()
        );
      }
      return;
    }

    if (SSL_set1_host(ssl, host.c_str()) != 1) {
      throw KmipIOException(
          kmipcore::KMIP_IO_FAILURE,
          "Failed to configure TLS hostname verification for '" + host +
              "': " + getOpenSslError()
      );
    }
  }

  static void ensure_tls_peer_verified(
      SSL *ssl, const NetClient::TlsVerificationOptions &options
  ) {
    if (!options.peer_verification) {
      return;
    }

    X509 *peer_cert = get_peer_certificate(ssl);
    if (peer_cert == nullptr) {
      throw KmipIOException(
          kmipcore::KMIP_IO_FAILURE,
          "TLS peer verification failed: server did not present a certificate"
      );
    }

#if OPENSSL_VERSION_NUMBER < 0x30000000L || defined(LIBRESSL_VERSION_NUMBER)
    // SSL_get_peer_certificate() bumps the refcount; release the reference.
    X509_free(peer_cert);
#endif

    const long verify_result = SSL_get_verify_result(ssl);
    if (verify_result != X509_V_OK) {
      throw KmipIOException(
          kmipcore::KMIP_IO_FAILURE,
          "TLS peer verification failed: " +
              std::string(X509_verify_cert_error_string(verify_result))
      );
    }
  }

  // The message for a failed BIO_do_connect(). For a refused server
  // certificate the error queue says only "certificate verify failed"; the
  // verify result says why.
  static std::string connect_error(SSL *ssl) {
    std::string message = "BIO_do_connect failed: " + getOpenSslError();
    const long verify_result = SSL_get_verify_result(ssl);
    if ((SSL_get_verify_mode(ssl) & SSL_VERIFY_PEER) != 0 &&
        verify_result != X509_V_OK) {
      if (!message.ends_with("; ")) {
        message += "; ";
      }
      message += "verification error: ";
      message += X509_verify_cert_error_string(verify_result);
    }
    return message;
  }

  void detail::throw_deadline_passed(
      const char *op, int timeout_ms, bool exchange_deadline
  ) {
    throw KmipIOException(
        kmipcore::KMIP_IO_FAILURE,
        exchange_deadline
            ? std::string("KMIP ") + op + " timed out: exchange deadline passed"
            : timeoutMessage(op, timeout_ms)
    );
  }

  void detail::set_auto_retry(SSL *ssl, int timeout_ms) {
    if (timeout_ms <= 0) {
      SSL_set_mode(ssl, SSL_MODE_AUTO_RETRY);
    } else {
      SSL_clear_mode(ssl, SSL_MODE_AUTO_RETRY);
    }
  }

  void detail::wait_for_bio_retry(
      BIO *bio,
      NetClient::Clock::time_point deadline,
      const char *op,
      int timeout_ms,
      bool exchange_deadline
  ) {
    int fd = -1;
    if (BIO_get_fd(bio, &fd) < 0 || fd < 0) {
      throw KmipIOException(
          kmipcore::KMIP_IO_FAILURE,
          std::string("Unable to obtain socket while waiting for ") + op
      );
    }

    const auto now = NetClient::Clock::now();
    if (now >= deadline) {
      throw_deadline_passed(op, timeout_ms, exchange_deadline);
    }
    // Rounded up, so that poll() does not return before the deadline, and
    // at most INT_MAX ms, which poll() takes as an int.
    const int wait_ms = static_cast<int>(std::min<long long>(
        std::chrono::ceil<std::chrono::milliseconds>(deadline - now).count(),
        INT_MAX
    ));

#ifdef _WIN32
    WSAPOLLFD pfd{};
    pfd.fd = static_cast<SOCKET>(fd);
#else
    struct pollfd pfd{};
    pfd.fd = fd;
#endif
    if (BIO_should_read(bio)) {
      pfd.events |= POLLIN;
    }
    if (BIO_should_write(bio)) {
      pfd.events |= POLLOUT;
    }
    if (pfd.events == 0) {
      pfd.events = POLLIN | POLLOUT;
    }

#ifdef _WIN32
    const int poll_ret = WSAPoll(&pfd, 1, wait_ms);
#else
    const int poll_ret = poll(&pfd, 1, wait_ms);
    if (poll_ret < 0 && errno == EINTR) {
      return;  // the caller retries and waits for the rest
    }
#endif
    if (poll_ret < 0) {
      throw KmipIOException(
          kmipcore::KMIP_IO_FAILURE,
          std::string("poll failed while waiting for ") + op + ": " +
              socket_error_string(last_socket_error())
      );
    }
    // Ready, or the wait ended (poll_ret == 0): the caller checks the
    // deadline before its next attempt.
  }

  bool NetClientOpenSSL::checkConnected() {
    if (is_connected()) {
      return true;
    }
    return connect();
  }

  NetClientOpenSSL::NetClientOpenSSL(
      const std::string &host,
      const std::string &port,
      const std::string &clientCertificateFn,
      const std::string &clientKeyFn,
      const std::string &serverCaCertFn,
      int timeout_ms,
      TlsVerificationOptions tls_verification
  )
    : NetClient(
          host,
          port,
          clientCertificateFn,
          clientKeyFn,
          serverCaCertFn,
          timeout_ms
      ) {
    m_tls_verification = tls_verification;
  }

  NetClientOpenSSL::~NetClientOpenSSL() {
    close();
  }

  // The server host in the two forms connect() needs.
  struct ServerHost {
    // For the certificate check and SNI: a DNS name or an IP address.
    std::string name;
    // For BIO_set_conn_hostname(): the name, with an IPv6 address (and its
    // zone ID) in brackets, so that OpenSSL does not read its last part as
    // a port.
    std::string address;
    // True for an IP address: the certificate is checked against an IP SAN
    // and no SNI is sent.
    bool is_ip;
  };

  // Letters, digits, '-' and '.' (RFC 1123 host names), and '_', which some
  // DNS names have. Not locale dependent, unlike std::isalnum().
  static bool is_host_name(const std::string &name) {
    return !name.empty() && std::all_of(name.begin(), name.end(), [](char c) {
      return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
             (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_';
    });
  }

  // An IPv6 zone ID: an interface index or name, whose form depends on the
  // system (RFC 4007, section 11). Refuses only what cannot be part of one:
  // a '/', a ']' that would end the brackets, a ':' that would start a port
  // (Linux interface names have neither '/' nor ':'), an ASCII space or an
  // ASCII control character. Bytes above 0x7f are accepted, as in UTF-8
  // interface names.
  static bool is_zone_id(const std::string &zone) {
    return !zone.empty() &&
           std::none_of(zone.begin(), zone.end(), [](unsigned char c) {
             return c == '/' || c == ']' || c == ':' || c <= ' ' || c == 0x7f;
           });
  }

  // True when a dotted IPv4 address (from position start of name) has an
  // octet with a leading zero, such as "010". inet_pton() of glibc refuses
  // it, but those of macOS and Windows read it as decimal, and getaddrinfo()
  // and OpenSSL 1.1.1 and 3.0 read such octets differently from each other.
  static bool
      has_leading_zero_octet(const std::string &name, std::size_t start) {
    for (std::size_t octet = start; octet < name.size();) {
      std::size_t end = name.find('.', octet);
      if (end == std::string::npos) {
        end = name.size();
      }
      if (end - octet > 1 && name[octet] == '0') {
        return true;
      }
      octet = end + 1;
    }
    return false;
  }

  // Not a2i_IPADDRESS(): OpenSSL 1.1.1 and 3.0 read an embedded IPv4 part
  // with sscanf(), so they also take spaces, signs, leading zeros and
  // octets above 255 there, and 1.1.1 characters after it.
  static bool is_ipv6_address(const std::string &name) {
    in6_addr addr{};
    if (inet_pton(AF_INET6, name.c_str(), &addr) != 1) {
      return false;
    }
    const std::size_t ipv4 = name.rfind(':') + 1;
    return name.find('.', ipv4) == std::string::npos ||
           !has_leading_zero_octet(name, ipv4);
  }

  // True when the socket layer reads name as an IPv4 address. getaddrinfo()
  // also takes octal ("0177.0.0.1" is 127.0.0.1), hex ("0x7f.0.0.1") and
  // short forms ("127.1"), which the certificate check reads differently
  // or not as an address at all.
  static bool is_numeric_ipv4(const std::string &name) {
    BIO_sock_init();  // WSAStartup() on Windows, before getaddrinfo()
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_flags = AI_NUMERICHOST;
    addrinfo *result = nullptr;
    if (getaddrinfo(name.c_str(), nullptr, &hints, &result) != 0) {
      return false;
    }
    freeaddrinfo(result);
    return true;
  }

  // Only digits and dots, such as "08.0.0.1". No DNS name is: a top-level
  // domain is not all digits (RFC 3696, section 2).
  static bool is_digits_and_dots(const std::string &name) {
    return std::all_of(name.begin(), name.end(), [](char c) {
      return (c >= '0' && c <= '9') || c == '.';
    });
  }

  // Four decimal octets without leading zeros, such as "192.0.2.1".
  static bool is_dotted_quad(const std::string &name) {
    in_addr addr{};
    return inet_pton(AF_INET, name.c_str(), &addr) == 1 &&
           !has_leading_zero_octet(name, 0);
  }

  // The host is a DNS name or an IP address; an IPv6 address may be in
  // brackets, and may have a zone ID ("fe80::1%eth0"), which only the socket
  // uses. Throws for anything else, before OpenSSL sees it: OpenSSL parses
  // the host as "host:port", and connects to the local host when no host
  // name is left (for "", ":5696", "[]" or "*") or when it cannot parse the
  // host at all (for "a:b:c" or "["). A NUL byte would cut the name short.
  // The port is a parameter of its own, so a host with a port is refused
  // too, and so is a name with characters no host name has, such as a space
  // or a '/'. A zone ID may have other characters (is_zone_id()).
  static ServerHost parse_server_host(const std::string &host) {
    if (host.empty()) {
      throw KmipIOException(
          kmipcore::KMIP_IO_FAILURE, "KMIP server host name must not be empty"
      );
    }
    // c_str() shows the host up to a NUL byte.
    const std::string shown =
        "KMIP server host '" + std::string(host.c_str()) + "'";
    if (host.find('\0') != std::string::npos) {
      throw KmipIOException(
          kmipcore::KMIP_IO_FAILURE, shown + " contains a NUL byte"
      );
    }

    const bool bracketed =
        host.size() >= 2 && host.front() == '[' && host.back() == ']';
    const std::string inner =
        bracketed ? host.substr(1, host.size() - 2) : host;
    const std::size_t percent = inner.find('%');
    const bool has_zone = percent != std::string::npos;
    const std::string name = inner.substr(0, percent);
    const bool ipv6 = is_ipv6_address(name) &&
                      (!has_zone || is_zone_id(inner.substr(percent + 1)));
    // An IPv4 address only as four decimal octets.
    const bool ipv4 = is_dotted_quad(name);
    const bool looks_like_ipv4 =
        is_numeric_ipv4(name) || is_digits_and_dots(name);
    const bool valid = ipv6 || (!bracketed && !has_zone && is_host_name(name) &&
                                (ipv4 || !looks_like_ipv4));
    if (!valid) {
      throw KmipIOException(
          kmipcore::KMIP_IO_FAILURE,
          shown +
              " is not a host name or an IP address (an IPv6 address may be "
              "in brackets; the port is a separate parameter)"
      );
    }
    return {name, ipv6 ? "[" + inner + "]" : name, ipv6 || ipv4};
  }

  bool NetClientOpenSSL::connect() {
    const BlockSigpipe block_sigpipe;
    const ServerHost server_host = parse_server_host(m_host);
    if (!m_isConnected) {
      bio_.reset();
      ctx_.reset();
    }

    std::unique_ptr<SSL_CTX, SslCtxDeleter> new_ctx(
        SSL_CTX_new(get_tls_client_method())
    );
    if (!new_ctx) {
      throw KmipIOException(
          kmipcore::KMIP_IO_FAILURE, "SSL_CTX_new failed: " + getOpenSslError()
      );
    }

#ifdef SSL_OP_CLEANSE_PLAINTEXT
    // Responses carry key material, and OpenSSL decrypts each record in its
    // own read buffer. Have it zero the plaintext once the caller has read
    // it, as the library does with its own buffers (OpenSSL 3.0 and later;
    // older versions have no such option).
    SSL_CTX_set_options(new_ctx.get(), SSL_OP_CLEANSE_PLAINTEXT);
#endif

    configure_tls_verification(
        new_ctx.get(), nullptr, std::string{}, false, m_tls_verification
    );

    if (SSL_CTX_use_certificate_file(
            new_ctx.get(), m_clientCertificateFn.c_str(), SSL_FILETYPE_PEM
        ) != 1) {
      throw KmipIOException(
          kmipcore::KMIP_IO_FAILURE,
          "Loading client certificate failed: " + m_clientCertificateFn + " (" +
              getOpenSslError() + ")"
      );
    }

    if (SSL_CTX_use_PrivateKey_file(
            new_ctx.get(), m_clientKeyFn.c_str(), SSL_FILETYPE_PEM
        ) != 1) {
      throw KmipIOException(
          kmipcore::KMIP_IO_FAILURE,
          "Loading client key failed: " + m_clientKeyFn + " (" +
              getOpenSslError() + ")"
      );
    }

    if (SSL_CTX_check_private_key(new_ctx.get()) != 1) {
      throw KmipIOException(
          kmipcore::KMIP_IO_FAILURE,
          "Client certificate/private key mismatch: " + getOpenSslError()
      );
    }

    if (SSL_CTX_load_verify_locations(
            new_ctx.get(), m_serverCaCertificateFn.c_str(), nullptr
        ) != 1) {
      throw KmipIOException(
          kmipcore::KMIP_IO_FAILURE,
          "Loading server CA certificate failed: " + m_serverCaCertificateFn +
              " (" + getOpenSslError() + ")"
      );
    }

    std::unique_ptr<BIO, BioDeleter> new_bio(
        BIO_new_ssl_connect(new_ctx.get())
    );
    if (!new_bio) {
      throw KmipIOException(
          kmipcore::KMIP_IO_FAILURE,
          "BIO_new_ssl_connect failed: " + getOpenSslError()
      );
    }

    SSL *ssl = nullptr;
    BIO_get_ssl(new_bio.get(), &ssl);
    if (!ssl) {
      throw KmipIOException(
          kmipcore::KMIP_IO_FAILURE, "BIO_get_ssl failed: " + getOpenSslError()
      );
    }

    configure_tls_verification(
        new_ctx.get(),
        ssl,
        server_host.name,
        server_host.is_ip,
        m_tls_verification
    );

    detail::set_auto_retry(ssl, m_timeout_ms);
    if (BIO_set_conn_hostname(new_bio.get(), server_host.address.c_str()) !=
        1) {
      throw KmipIOException(
          kmipcore::KMIP_IO_FAILURE,
          "BIO_set_conn_hostname failed for '" + server_host.address +
              "': " + getOpenSslError()
      );
    }
    BIO_set_conn_port(new_bio.get(), m_port.c_str());

    std::optional<NetClient::Clock::time_point> deadline;
    if (m_timeout_ms > 0) {
      if (BIO_set_nbio(new_bio.get(), 1) != 1) {
        throw KmipIOException(
            kmipcore::KMIP_IO_FAILURE, "BIO_set_nbio(1) failed before connect"
        );
      }
      deadline =
          NetClient::Clock::now() + std::chrono::milliseconds(m_timeout_ms);
      // The socket stays non-blocking: send() and recv() wait with poll()
      // against a deadline, as the handshake does. A socket timeout
      // (SO_RCVTIMEO) would restart with every byte the peer sends.
    }
    // Runs BIO_do_connect() on bio until it completes. As in
    // io_with_deadline(): the deadline is checked before every attempt, so
    // no attempt starts after it, even when the wait before it ended late.
    const auto do_connect = [&](BIO *bio) {
      for (;;) {
        if (deadline && NetClient::Clock::now() >= *deadline) {
          detail::throw_deadline_passed(
              "connect/handshake", m_timeout_ms, false
          );
        }
        ERR_clear_error();
        if (BIO_do_connect(bio) == 1) {
          return;
        }
        if (!deadline || !BIO_should_retry(bio)) {
          throw KmipIOException(kmipcore::KMIP_IO_FAILURE, connect_error(ssl));
        }
        detail::wait_for_bio_retry(
            bio, *deadline, "connect/handshake", m_timeout_ms
        );
      }
    };
    // The TCP connection first, then the handshake, so that SO_NOSIGPIPE
    // is set before the handshake writes. (macOS raises SIGPIPE in the
    // process, not in the writing thread, so BlockSigpipe would not do.)
    BIO *const socket_bio = BIO_next(new_bio.get());
    do_connect(socket_bio);
#ifdef SO_NOSIGPIPE
    int fd = -1;
    const int on = 1;
    if (BIO_get_fd(socket_bio, &fd) < 0 || fd < 0) {
      throw KmipIOException(
          kmipcore::KMIP_IO_FAILURE, "Setting SO_NOSIGPIPE failed: no socket"
      );
    }
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on)) != 0) {
      throw KmipIOException(
          kmipcore::KMIP_IO_FAILURE,
          "Setting SO_NOSIGPIPE failed: " +
              socket_error_string(last_socket_error())
      );
    }
#endif
    do_connect(new_bio.get());

    ensure_tls_peer_verified(ssl, m_tls_verification);

    bio_ = std::move(new_bio);
    ctx_ = std::move(new_ctx);

    m_isConnected = true;
    return true;
  }

  void NetClientOpenSSL::close() {
    const BlockSigpipe block_sigpipe;  // freeing the BIO sends close_notify
    m_isConnected = false;
    bio_.reset();
    ctx_.reset();
  }

  int NetClientOpenSSL::send(std::span<const std::uint8_t> data) {
    if (!checkConnected()) {
      return -1;
    }
    // At most one TLS record per call: one BIO_write() of a larger buffer
    // sends all of it before it returns, however long that takes, while the
    // caller checks its deadline only between calls. A retry after
    // SSL_ERROR_WANT_WRITE passes the same buffer and length, as OpenSSL
    // requires.
    const int dlen = static_cast<int>(
        std::min<std::size_t>(data.size(), SSL3_RT_MAX_PLAIN_LENGTH)
    );
    const BlockSigpipe block_sigpipe;
    return detail::io_with_deadline(
        bio_.get(), m_io_deadline, m_timeout_ms, "send", [&] {
          return BIO_write(bio_.get(), data.data(), dlen);
        }
    );
  }

  int NetClientOpenSSL::recv(std::span<std::uint8_t> data) {
    if (!checkConnected()) {
      return -1;
    }
    const int dlen =
        static_cast<int>(std::min<std::size_t>(data.size(), INT_MAX));
    const BlockSigpipe block_sigpipe;  // OpenSSL may write while reading
    return detail::io_with_deadline(
        bio_.get(), m_io_deadline, m_timeout_ms, "receive", [&] {
          return BIO_read(bio_.get(), data.data(), dlen);
        }
    );
  }

}  // namespace kmipclient
