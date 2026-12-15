/* Copyright (c) 2025 Percona LLC and/or its affiliates. All rights reserved.
 *
 * This file is dual licensed under the terms of the Apache 2.0 License and
 * the BSD 3-Clause License. See the LICENSE file in the root of this
 * repository for more information.
 */

#ifndef KMIPNETCLILENTOPENSSL_HPP
#define KMIPNETCLILENTOPENSSL_HPP

#include "kmipclient/NetClient.hpp"

#include <memory>

extern "C" {  // we do not want to expose SSL stuff to this class users
typedef struct ssl_ctx_st SSL_CTX;
typedef struct bio_st BIO;
void SSL_CTX_free(SSL_CTX *);
void BIO_free_all(BIO *);
}

namespace kmipclient {

  /**
   * @brief OpenSSL BIO-based implementation of @ref NetClient.
   *
   * A write to a connection the peer has closed fails instead of raising
   * SIGPIPE: the socket gets SO_NOSIGPIPE where it exists (macOS); elsewhere
   * on POSIX, connect(), send(), recv() and close() block SIGPIPE in the
   * calling thread while they run, unless it is blocked there already, and
   * discard a SIGPIPE raised meanwhile, also one sent to the process.
   */
  class NetClientOpenSSL : public NetClient {
  public:
    /**
     * Default transport timeout (connect/handshake, and each exchange), in
     * ms. An exchange must deliver the whole response in this time: pass a
     * larger timeout_ms for large responses or slow links.
     */
    static constexpr int DEFAULT_TIMEOUT_MS = 500;

    /**
     * @brief Constructs an OpenSSL-backed transport.
     * @param host KMIP server host name or IP address, without a port; an
     *        IPv6 address may be in brackets ("::1" or "[::1]") and may have
     *        a zone ID ("[fe80::1%eth0]"). connect() throws KmipIOException
     *        for an empty host, one with a port, or one with a character no
     *        host name has (such as '*', ' ', '/' or a NUL byte). A zone ID
     *        may have any character but '/', ']', ':', an ASCII space or an
     *        ASCII control character.
     * @param port KMIP server port.
     * @param clientCertificateFn Path to client certificate in PEM.
     * @param clientKeyFn Path to client private key in PEM.
     * @param serverCaCertFn Path to trusted server CA/certificate in PEM.
     * @param timeout_ms Timeout in milliseconds for the TCP connect and TLS
     *        handshake together, and for each request/response exchange as a
     *        whole (see NetClient::set_io_deadline()). With a positive value
     *        the socket stays non-blocking and every wait is bounded by it.
     * @param tls_verification TLS peer/hostname verification settings.
     *        Defaults to {true, true} (peer and hostname verification both
     *        enabled). Callers that need to disable verification (e.g. test or
     *        development setups) must opt in explicitly, either by passing the
     *        flags here or via set_tls_verification() afterwards.
     */
    NetClientOpenSSL(
        const std::string &host,
        const std::string &port,
        const std::string &clientCertificateFn,
        const std::string &clientKeyFn,
        const std::string &serverCaCertFn,
        int timeout_ms = DEFAULT_TIMEOUT_MS,
        TlsVerificationOptions tls_verification = {}
    );
    /** @brief Releases OpenSSL resources and closes any open connection. */
    ~NetClientOpenSSL() override;
    // no copy, no move
    NetClientOpenSSL(const NetClientOpenSSL &) = delete;
    NetClientOpenSSL &operator=(const NetClientOpenSSL &) = delete;
    NetClientOpenSSL(NetClientOpenSSL &&) = delete;
    NetClientOpenSSL &operator=(NetClientOpenSSL &&) = delete;

    /**
     * @brief Establishes a TLS connection to the configured KMIP endpoint.
     *        Honors timeout_ms for both TCP connect and TLS handshake.
     *        The handshake also honors the TLS verification settings configured
     *        via @ref set_tls_verification().
     * @return true on success, false on failure.
     */
    bool connect() override;
    /** @brief Closes the underlying OpenSSL BIO connection. */
    void close() override;
    /**
     * @brief Sends raw bytes through the TLS channel.
     *
     * With a positive timeout_ms, waits no longer than io_deadline(), or
     * timeout_ms when no deadline is set, and clears the calling thread's
     * OpenSSL error queue (ERR_clear_error()) before each attempt. Sends at
     * most one TLS record (16 KiB) per call, so that the caller can check
     * its deadline between records.
     * @param data Source buffer.
     * @return Number of bytes sent, which can be fewer than data.size(), or
     *         -1 on failure.
     * @throws KmipIOException when the wait times out.
     */
    int send(std::span<const std::uint8_t> data) override;
    /**
     * @brief Receives raw bytes through the TLS channel.
     *
     * Waits and clears the OpenSSL error queue as @ref send does.
     * @param data Destination buffer.
     * @return Number of bytes read, or -1 on failure.
     * @throws KmipIOException when the wait times out.
     */
    int recv(std::span<std::uint8_t> data) override;

  private:
    struct SslCtxDeleter {
      void operator()(SSL_CTX *ptr) const { SSL_CTX_free(ptr); }
    };
    struct BioDeleter {
      void operator()(BIO *ptr) const { BIO_free_all(ptr); }
    };

    std::unique_ptr<SSL_CTX, SslCtxDeleter> ctx_;
    std::unique_ptr<BIO, BioDeleter> bio_;

    bool checkConnected();
  };

}  // namespace kmipclient

#endif  // KMIPNETCLILENTOPENSSL_HPP
