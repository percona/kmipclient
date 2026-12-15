/* Copyright (c) 2025 Percona LLC and/or its affiliates. All rights reserved.
 *
 * This file is dual licensed under the terms of the Apache 2.0 License and
 * the BSD 3-Clause License. See the LICENSE file in the root of this
 * repository for more information.
 */

#include "../src/IOUtils.hpp"

#include "TlsTestServer.hpp"
#include "kmipclient/Kmip.hpp"
#include "kmipclient/KmipIOException.hpp"
#include "kmipclient/NetClientOpenSSL.hpp"
#include "kmipcore/kmip_basics.hpp"
#include "kmipcore/kmip_enums.hpp"
#include "kmipcore/kmip_logger.hpp"
#include "kmipcore/serialization_buffer.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <future>
#include <gtest/gtest.h>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <vector>

#ifndef _WIN32
  #include <arpa/inet.h>
  #include <csignal>
  #include <netinet/in.h>
  #include <openssl/err.h>
  #include <openssl/ssl.h>
  #include <poll.h>
  #include <pthread.h>
  #include <sys/socket.h>
#endif

namespace {

  class CollectingLogger final : public kmipcore::Logger {
  public:
    [[nodiscard]] bool shouldLog(kmipcore::LogLevel level) const override {
      return level == kmipcore::LogLevel::Debug;
    }

    void log(const kmipcore::LogRecord &record) override {
      records.push_back(record);
    }

    std::vector<kmipcore::LogRecord> records;
  };

  class FakeNetClient final : public kmipclient::NetClient {
  public:
    FakeNetClient()
      : NetClient("host", "5696", "client.pem", "client.key", "ca.pem", 1000) {}

    bool connect() override {
      ++connect_calls;
      m_isConnected = connect_result;
      return connect_result;
    }

    void close() override {
      ++close_calls;
      m_isConnected = false;
    }

    int send(std::span<const std::uint8_t> data) override {
      ++send_calls;

      const int desired = send_plan_index < static_cast<int>(send_plan.size())
                            ? send_plan[send_plan_index++]
                            : static_cast<int>(data.size());
      if (desired <= 0) {
        return desired;
      }

      const int sent = std::min(desired, static_cast<int>(data.size()));
      sent_bytes.insert(sent_bytes.end(), data.begin(), data.begin() + sent);
      return sent;
    }

    int recv(std::span<std::uint8_t> data) override {
      if (recv_offset >= response_bytes.size()) {
        return 0;
      }

      const size_t count =
          std::min(data.size(), response_bytes.size() - recv_offset);
      std::copy_n(response_bytes.data() + recv_offset, count, data.data());
      recv_offset += count;
      return static_cast<int>(count);
    }

    std::vector<int> send_plan;
    std::vector<uint8_t> response_bytes;
    std::vector<uint8_t> sent_bytes;
    int send_calls = 0;
    bool connect_result = true;
    int connect_calls = 0;
    int close_calls = 0;

  private:
    int send_plan_index = 0;
    size_t recv_offset = 0;
  };

  // Returns one byte per recv() after a pause (with whole_reads, all the
  // bytes asked for), takes one byte per send() after a pause when
  // trickle_send is set, and records the deadline it sees on every call.
  class TricklingNetClient final : public kmipclient::NetClient {
  public:
    TricklingNetClient(int timeout_ms, std::chrono::milliseconds per_byte)
      : NetClient("host", "5696", "c.pem", "c.key", "ca.pem", timeout_ms),
        per_byte_(per_byte) {}

    bool connect() override {
      std::this_thread::sleep_for(connect_delay);
      m_isConnected = true;
      return true;
    }
    void close() override { m_isConnected = false; }

    int send(std::span<const std::uint8_t> data) override {
      if (!is_connected()) {
        connect();  // as NetClientOpenSSL does
      }
      deadlines_seen.push_back(io_deadline());
      if (trickle_send && !data.empty()) {
        std::this_thread::sleep_for(per_byte_);
        return 1;
      }
      return static_cast<int>(data.size());
    }

    int recv(std::span<std::uint8_t> data) override {
      deadlines_seen.push_back(io_deadline());
      if (data.empty() || offset_ >= response_bytes.size()) {
        return 0;
      }
      std::this_thread::sleep_for(per_byte_);
      const size_t count =
          whole_reads ? std::min(data.size(), response_bytes.size() - offset_)
                      : 1;
      std::copy_n(response_bytes.data() + offset_, count, data.data());
      offset_ += count;
      return static_cast<int>(count);
    }

    std::vector<uint8_t> response_bytes;
    std::vector<std::optional<Clock::time_point>> deadlines_seen;
    std::chrono::milliseconds connect_delay{0};
    bool trickle_send = false;
    bool whole_reads = false;

  private:
    std::chrono::milliseconds per_byte_;
    size_t offset_ = 0;
  };

  // Forwards every call to a wrapped NetClient and keeps no state of its own.
  class ForwardingNetClient final : public kmipclient::NetClient {
  public:
    explicit ForwardingNetClient(kmipclient::NetClient &inner)
      : NetClient(
            "host", "5696", "c.pem", "c.key", "ca.pem", inner.timeout_ms()
        ),
        inner_(inner) {}

    bool connect() override { return inner_.connect(); }
    void close() override { inner_.close(); }
    [[nodiscard]] bool is_connected() const noexcept override {
      return inner_.is_connected();
    }
    void set_io_deadline(
        std::optional<Clock::time_point> deadline
    ) noexcept override {
      NetClient::set_io_deadline(deadline);
      inner_.set_io_deadline(deadline);
    }
    int send(std::span<const std::uint8_t> data) override {
      return inner_.send(data);
    }
    int recv(std::span<std::uint8_t> data) override {
      return inner_.recv(data);
    }

  private:
    kmipclient::NetClient &inner_;
  };

  // Runs do_exchange() and returns the message of the KmipIOException it
  // throws, or "" when it succeeds.
  std::string exchange_error(
      kmipclient::IOUtils &io,
      std::span<const uint8_t> request,
      size_t max_message_size = 1024
  ) {
    kmipcore::secure_bytes response;
    try {
      io.do_exchange(request, response, max_message_size);
    } catch (const kmipclient::KmipIOException &e) {
      return e.what();
    }
    return "";
  }

  testing::AssertionResult
      contains(const std::string &text, const std::string &part) {
    if (text.find(part) != std::string::npos) {
      return testing::AssertionSuccess();
    }
    return testing::AssertionFailure()
        << "\"" << text << "\" does not contain \"" << part << "\"";
  }

  std::vector<uint8_t>
      build_response_with_payload(const std::vector<uint8_t> &payload) {
    const auto len = static_cast<int32_t>(payload.size());
    std::vector<uint8_t> out{
        0,
        0,
        0,
        0,
        static_cast<uint8_t>((len >> 24) & 0xFF),
        static_cast<uint8_t>((len >> 16) & 0xFF),
        static_cast<uint8_t>((len >> 8) & 0xFF),
        static_cast<uint8_t>(len & 0xFF)
    };
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
  }

  kmipcore::secure_bytes
      serialize_element(const std::shared_ptr<kmipcore::Element> &element) {
    kmipcore::SerializationBuffer buf;
    element->serialize(buf);
    return buf.release();
  }

}  // namespace

static_assert(
    std::is_move_constructible_v<kmipclient::Kmip>,
    "Kmip must be move-constructible"
);
static_assert(
    std::is_move_assignable_v<kmipclient::Kmip>, "Kmip must be move-assignable"
);
static_assert(
    !std::is_copy_constructible_v<kmipclient::Kmip>,
    "Kmip must remain non-copyable"
);
static_assert(
    !std::is_copy_assignable_v<kmipclient::Kmip>,
    "Kmip must remain non-copy-assignable"
);

TEST(IOUtilsTest, SendRetriesOnShortWritesUntilComplete) {
  FakeNetClient nc;
  nc.send_plan = {3, 2, 128};
  nc.response_bytes = build_response_with_payload({0x42});

  kmipclient::IOUtils io(nc);
  const std::vector<uint8_t> request{0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
  kmipcore::secure_bytes response;

  ASSERT_NO_THROW(io.do_exchange(request, response, 1024));
  EXPECT_EQ(nc.sent_bytes, request);
  EXPECT_EQ(nc.send_calls, 3);
  EXPECT_EQ(response, nc.response_bytes);
}

TEST(IOUtilsTest, SendFailsIfTransportStopsProgress) {
  FakeNetClient nc;
  nc.send_plan = {2, 0};
  nc.response_bytes = build_response_with_payload({0x42});

  kmipclient::IOUtils io(nc);
  const std::vector<uint8_t> request{0, 1, 2, 3};
  kmipcore::secure_bytes response;

  EXPECT_THROW(
      io.do_exchange(request, response, 1024), kmipclient::KmipIOException
  );
}

TEST(IOUtilsTest, AcceptsResponsesLargerThanLegacy64KiBLimit) {
  FakeNetClient nc;
  const std::size_t payload_size = 128 * 1024;
  nc.response_bytes =
      build_response_with_payload(std::vector<uint8_t>(payload_size, 0xAB));

  kmipclient::IOUtils io(nc);
  const std::vector<uint8_t> request{0x01};
  kmipcore::secure_bytes response;

  ASSERT_NO_THROW(
      io.do_exchange(request, response, kmipcore::KMIP_MAX_MESSAGE_SIZE)
  );
  EXPECT_EQ(response, nc.response_bytes);
}

TEST(IOUtilsTest, RejectsResponseThatExceedsCallerLimit) {
  FakeNetClient nc;
  nc.response_bytes =
      build_response_with_payload(std::vector<uint8_t>(2048, 0x11));

  kmipclient::IOUtils io(nc);
  const std::vector<uint8_t> request{0x01};
  kmipcore::secure_bytes response;

  try {
    io.do_exchange(request, response, 1024);
    FAIL() << "Expected do_exchange to reject oversized response";
  } catch (const kmipclient::KmipIOException &e) {
    EXPECT_EQ(e.code().value(), kmipcore::KMIP_EXCEED_MAX_MESSAGE_SIZE);
    EXPECT_NE(std::string(e.what()).find("allowed: 1024"), std::string::npos);
  }
}

TEST(
    IOUtilsTest, RejectsResponseThatExceedsHardLimitEvenIfCallerLimitIsHigher
) {
  FakeNetClient nc;
  nc.response_bytes = build_response_with_payload(
      std::vector<uint8_t>(kmipcore::KMIP_MAX_MESSAGE_HARD_LIMIT + 1, 0x22)
  );

  kmipclient::IOUtils io(nc);
  const std::vector<uint8_t> request{0x01};
  kmipcore::secure_bytes response;

  try {
    io.do_exchange(
        request, response, kmipcore::KMIP_MAX_MESSAGE_HARD_LIMIT * 2
    );
    FAIL() << "Expected do_exchange to enforce hard response limit";
  } catch (const kmipclient::KmipIOException &e) {
    EXPECT_EQ(e.code().value(), kmipcore::KMIP_EXCEED_MAX_MESSAGE_SIZE);
    EXPECT_NE(
        std::string(e.what()).find(
            "allowed: " + std::to_string(kmipcore::KMIP_MAX_MESSAGE_HARD_LIMIT)
        ),
        std::string::npos
    );
  }
}

TEST(IOUtilsTest, TimeoutBoundsTheWholeExchange) {
  // 400 bytes at 5 ms each take 2 s; every single call is far below the
  // 200 ms timeout, so only a deadline for the whole exchange stops it.
  TricklingNetClient nc(200, std::chrono::milliseconds(5));
  nc.response_bytes = build_response_with_payload(std::vector<uint8_t>(392));
  kmipclient::IOUtils io(nc);
  kmipcore::secure_bytes response;

  const auto start = std::chrono::steady_clock::now();
  EXPECT_THROW(
      io.do_exchange(std::vector<uint8_t>{0, 1, 2, 3}, response, 1 << 20),
      kmipclient::KmipIOException
  );
  EXPECT_LT(std::chrono::steady_clock::now() - start, std::chrono::seconds(1));

  // One deadline, the same on every call, cleared afterwards.
  ASSERT_FALSE(nc.deadlines_seen.empty());
  ASSERT_TRUE(nc.deadlines_seen.front().has_value());
  for (const auto &deadline : nc.deadlines_seen) {
    EXPECT_EQ(deadline, nc.deadlines_seen.front());
  }
  EXPECT_FALSE(nc.io_deadline().has_value());
}

TEST(IOUtilsTest, ReconnectIsNotPartOfTheExchange) {
  // The reconnect takes 900 ms and the response about 135 ms: this fits in
  // the 1000 ms timeout only if the deadline starts after the reconnect.
  TricklingNetClient nc(1000, std::chrono::milliseconds(15));
  nc.connect_delay = std::chrono::milliseconds(900);
  nc.response_bytes = build_response_with_payload({0x42});
  kmipclient::IOUtils io(nc);
  kmipcore::secure_bytes response;

  io.do_exchange(std::vector<uint8_t>{0, 1, 2, 3}, response, 1024);
  EXPECT_EQ(response.size(), 9u);
  EXPECT_FALSE(nc.io_deadline().has_value());
}

TEST(IOUtilsTest, EarlierCallerDeadlineIsKeptAndRestored) {
  TricklingNetClient nc(5000, std::chrono::milliseconds(5));
  nc.response_bytes = build_response_with_payload(std::vector<uint8_t>(392));
  const auto caller_deadline =
      kmipclient::NetClient::Clock::now() + std::chrono::milliseconds(100);
  nc.set_io_deadline(caller_deadline);
  kmipclient::IOUtils io(nc);
  kmipcore::secure_bytes response;

  EXPECT_THROW(
      io.do_exchange(std::vector<uint8_t>{0, 1, 2, 3}, response, 1 << 20),
      kmipclient::KmipIOException
  );
  ASSERT_FALSE(nc.deadlines_seen.empty());
  EXPECT_EQ(nc.deadlines_seen.front(), caller_deadline);
  EXPECT_EQ(nc.io_deadline(), caller_deadline);
}

TEST(IOUtilsTest, TimeoutBoundsTheWholeSend) {
  // 400 bytes at 5 ms each take 2 s; every single send() is far below the
  // 200 ms timeout.
  TricklingNetClient nc(200, std::chrono::milliseconds(5));
  nc.trickle_send = true;
  nc.response_bytes = build_response_with_payload({0x42});
  kmipclient::IOUtils io(nc);

  const auto start = std::chrono::steady_clock::now();
  EXPECT_TRUE(contains(
      exchange_error(io, std::vector<uint8_t>(400, 0x42)),
      "KMIP send timed out: exchange deadline passed"
  ));
  EXPECT_LT(std::chrono::steady_clock::now() - start, std::chrono::seconds(1));
}

TEST(IOUtilsTest, LastBytesAfterTheDeadlineAreRejected) {
  // Each recv() returns all it is asked for after 60 ms: the header at about
  // 60 ms, the body at about 120 ms, past the 100 ms deadline.
  TricklingNetClient nc(100, std::chrono::milliseconds(60));
  nc.whole_reads = true;
  nc.response_bytes = build_response_with_payload({0x42});
  kmipclient::IOUtils io(nc);

  EXPECT_TRUE(contains(
      exchange_error(io, std::vector<uint8_t>{0, 1, 2, 3}),
      "KMIP receive timed out: exchange deadline passed"
  ));
  EXPECT_FALSE(nc.is_connected());
}

TEST(IOUtilsTest, EmptyRequestIsRejectedBeforeReconnecting) {
  FakeNetClient nc;  // not connected
  nc.connect_result = false;
  kmipclient::IOUtils io(nc);

  EXPECT_TRUE(contains(
      exchange_error(io, std::vector<uint8_t>{}),
      "Can not send empty KMIP request."
  ));
  EXPECT_EQ(nc.connect_calls, 0);
}

TEST(IOUtilsTest, FailedReconnectEndsTheExchange) {
  FakeNetClient nc;  // not connected
  nc.connect_result = false;
  kmipclient::IOUtils io(nc);

  EXPECT_TRUE(contains(
      exchange_error(io, std::vector<uint8_t>{0, 1, 2, 3}),
      "Can not connect to the KMIP server."
  ));
  EXPECT_EQ(nc.connect_calls, 1);
  EXPECT_EQ(nc.send_calls, 0);
  EXPECT_EQ(nc.close_calls, 1);
  EXPECT_FALSE(nc.is_connected());
}

TEST(IOUtilsTest, WrapperThatForwardsIsConnectedIsNotReconnected) {
  FakeNetClient inner;
  const auto one = build_response_with_payload({0x42});
  for (int i = 0; i < 3; ++i) {
    inner.response_bytes.insert(
        inner.response_bytes.end(), one.begin(), one.end()
    );
  }
  ForwardingNetClient nc(inner);
  ASSERT_TRUE(nc.connect());
  kmipclient::IOUtils io(nc);

  for (int i = 0; i < 3; ++i) {
    EXPECT_EQ(exchange_error(io, std::vector<uint8_t>{0, 1, 2, 3}), "");
  }
  EXPECT_EQ(inner.connect_calls, 1);
}

TEST(IOUtilsTest, DebugLoggingRedactsSensitiveTtlvFields) {
  FakeNetClient nc;

  auto request = kmipcore::Element::createStructure(
      kmipcore::tag::KMIP_TAG_REQUEST_MESSAGE
  );
  request->asStructure()->add(
      kmipcore::Element::createTextString(
          kmipcore::tag::KMIP_TAG_USERNAME, "alice"
      )
  );
  request->asStructure()->add(
      kmipcore::Element::createTextString(
          kmipcore::tag::KMIP_TAG_PASSWORD, "s3cr3t"
      )
  );
  request->asStructure()->add(
      kmipcore::Element::createByteString(
          kmipcore::tag::KMIP_TAG_KEY_MATERIAL, {0xDE, 0xAD, 0xBE, 0xEF}
      )
  );
  const auto request_bytes = serialize_element(request);

  auto response = kmipcore::Element::createStructure(
      kmipcore::tag::KMIP_TAG_RESPONSE_MESSAGE
  );
  auto secret_data =
      kmipcore::Element::createStructure(kmipcore::tag::KMIP_TAG_SECRET_DATA);
  secret_data->asStructure()->add(
      kmipcore::Element::createEnumeration(
          kmipcore::tag::KMIP_TAG_SECRET_DATA_TYPE,
          static_cast<int32_t>(
              kmipcore::secret_data_type::KMIP_SECDATA_PASSWORD
          )
      )
  );
  response->asStructure()->add(secret_data);
  {
    const auto sb = serialize_element(response);
    nc.response_bytes.assign(sb.begin(), sb.end());
  }

  auto logger = std::make_shared<CollectingLogger>();
  kmipclient::IOUtils io(nc, logger);
  kmipcore::secure_bytes response_bytes;

  ASSERT_NO_THROW(io.do_exchange(request_bytes, response_bytes, 1024));
  ASSERT_EQ(logger->records.size(), 2u);

  const std::string combined =
      logger->records[0].message + "\n" + logger->records[1].message;
  EXPECT_NE(combined.find("Username"), std::string::npos);
  EXPECT_NE(combined.find("Password"), std::string::npos);
  EXPECT_NE(combined.find("KeyMaterial"), std::string::npos);
  EXPECT_NE(combined.find("SecretData"), std::string::npos);
  EXPECT_NE(combined.find("<redacted sensitive"), std::string::npos);
  EXPECT_EQ(combined.find("alice"), std::string::npos);
  EXPECT_EQ(combined.find("s3cr3t"), std::string::npos);
  EXPECT_EQ(combined.find("DE AD BE EF"), std::string::npos);
}

TEST(NetClientTest, TlsVerificationDefaultsToPeerAndHostnameEnabled) {
  FakeNetClient nc;

  const auto options = nc.tls_verification();
  EXPECT_TRUE(options.peer_verification);
  EXPECT_TRUE(options.hostname_verification);
}

TEST(NetClientTest, TlsVerificationCanBeUpdatedBeforeConnect) {
  FakeNetClient nc;

  nc.set_tls_verification({
      .peer_verification = true,
      .hostname_verification = false,
  });

  auto options = nc.tls_verification();
  EXPECT_TRUE(options.peer_verification);
  EXPECT_FALSE(options.hostname_verification);

  nc.set_tls_verification({
      .peer_verification = false,
      .hostname_verification = false,
  });

  options = nc.tls_verification();
  EXPECT_FALSE(options.peer_verification);
  EXPECT_FALSE(options.hostname_verification);
}

TEST(NetClientOpenSSLTest, TlsVerificationSettingsAreStoredOnTransport) {
  kmipclient::NetClientOpenSSL nc(
      "kmip.example.test", "5696", "client.pem", "client.key", "ca.pem", 1000
  );

  nc.set_tls_verification({
      .peer_verification = true,
      .hostname_verification = false,
  });

  const auto options = nc.tls_verification();
  EXPECT_TRUE(options.peer_verification);
  EXPECT_FALSE(options.hostname_verification);
}

#ifndef _WIN32

namespace {

  using kmipclient::NetClientOpenSSL;
  using kmipclient::test::TempDir;
  using kmipclient::test::TestCert;

  void set_sigpipe_blocked(bool blocked) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGPIPE);
    pthread_sigmask(blocked ? SIG_BLOCK : SIG_UNBLOCK, &set, nullptr);
  }

  // Makes a test server whose threads, which inherit this thread's mask,
  // block SIGPIPE: only the client's writes are under test, and the server
  // writes too, also in SSL_accept() (session tickets). SIGPIPE is at its
  // default action afterwards: TlsTestServer ignores it while it exists and
  // then restores what it found.
  template<typename Server, typename... Args>
  std::unique_ptr<Server> start_server(Args &&...args) {
    std::signal(SIGPIPE, SIG_DFL);
    sigset_t set;
    sigset_t old_mask;
    sigemptyset(&set);
    sigaddset(&set, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &set, &old_mask);
    auto server = std::make_unique<Server>(std::forward<Args>(args)...);
    pthread_sigmask(SIG_SETMASK, &old_mask, nullptr);
    std::signal(SIGPIPE, SIG_DFL);
    return server;
  }

  // TlsTestServer handlers. Both end the connection without close_notify.
  void close_at_once(SSL *ssl) {
    SSL_set_quiet_shutdown(ssl, 1);
  }

  // Resets the connection once the request has arrived, without reading
  // it. The client's read then fails, and its next write is close_notify.
  void reset_on_request(SSL *ssl) {
    pollfd request{SSL_get_fd(ssl), POLLIN, 0};
    (void) ::poll(&request, 1, 5000);
    struct linger reset{};
    reset.l_onoff = 1;
    reset.l_linger = 0;
    setsockopt(SSL_get_fd(ssl), SOL_SOCKET, SO_LINGER, &reset, sizeof reset);
    SSL_set_quiet_shutdown(ssl, 1);
  }

  std::atomic<bool> key_update_sent{false};

  // Reads the 100-byte request, sends a KeyUpdate that asks for one back
  // (TLS 1.3 only) and a byte of data, and resets the connection.
  void reset_after_key_update(SSL *ssl) {
    std::vector<std::uint8_t> request(100);
    for (size_t got = 0, n = 0; got < request.size(); got += n) {
      if (SSL_read_ex(ssl, request.data() + got, request.size() - got, &n) !=
          1) {
        break;
      }
    }
    const std::uint8_t byte = 0x42;
    key_update_sent = SSL_key_update(ssl, SSL_KEY_UPDATE_REQUESTED) == 1 &&
                      SSL_write(ssl, &byte, 1) == 1;
    struct linger reset{};
    reset.l_onoff = 1;
    reset.l_linger = 0;
    setsockopt(SSL_get_fd(ssl), SOL_SOCKET, SO_LINGER, &reset, sizeof reset);
    SSL_set_quiet_shutdown(ssl, 1);
  }

  // A TLS 1.2 server for one connection: it sends its first handshake
  // flight and closes the connection without reading the client's reply.
  // (TlsTestServer completes the handshake.)
  class Tls12ServerClosingInHandshake {
  public:
    explicit Tls12ServerClosingInHandshake(const TestCert &cert)
      : ctx_(SSL_CTX_new(TLS_server_method()), SSL_CTX_free) {
      if (!ctx_ ||
          SSL_CTX_set_max_proto_version(ctx_.get(), TLS1_2_VERSION) != 1 ||
          SSL_CTX_use_certificate_file(
              ctx_.get(), cert.cert().c_str(), SSL_FILETYPE_PEM
          ) != 1 ||
          SSL_CTX_use_PrivateKey_file(
              ctx_.get(), cert.key().c_str(), SSL_FILETYPE_PEM
          ) != 1) {
        throw std::runtime_error("server SSL_CTX setup failed");
      }
      sockaddr_in addr{};
      addr.sin_family = AF_INET;
      addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      socklen_t addr_len = sizeof(addr);
      if (!listener_.valid() ||
          ::bind(
              listener_.get(), reinterpret_cast<sockaddr *>(&addr), addr_len
          ) != 0 ||
          ::listen(listener_.get(), 1) != 0 ||
          ::getsockname(
              listener_.get(), reinterpret_cast<sockaddr *>(&addr), &addr_len
          ) != 0) {
        throw std::runtime_error("server socket setup failed");
      }
      port_ = ntohs(addr.sin_port);
      thread_ = std::thread([this] { serve(); });
    }
    ~Tls12ServerClosingInHandshake() {
      if (thread_.joinable()) {
        thread_.join();
      }
    }
    Tls12ServerClosingInHandshake(const Tls12ServerClosingInHandshake &) =
        delete;
    Tls12ServerClosingInHandshake &
        operator=(const Tls12ServerClosingInHandshake &) = delete;

    [[nodiscard]] std::string port() const { return std::to_string(port_); }

    // Waits for the connection to end; returns whether the flight was sent.
    bool flight_sent() {
      thread_.join();
      return flight_sent_;
    }

  private:
    void serve() {
      pollfd ready{listener_.get(), POLLIN, 0};
      if (::poll(&ready, 1, 5000) != 1) {
        return;
      }
      const kmipclient::test::Socket conn(
          ::accept(listener_.get(), nullptr, nullptr)
      );
      if (!conn.valid() || !kmipclient::test::set_read_timeout(
                               conn.get(), std::chrono::seconds(5)
                           )) {
        return;
      }
  #ifdef SO_NOSIGPIPE
      const int on = 1;  // macOS raises SIGPIPE in the process
      setsockopt(conn.get(), SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
  #endif
      const std::string flight = first_flight(conn.get());
      flight_sent_ = !flight.empty() &&
                     ::send(conn.get(), flight.data(), flight.size(), 0) ==
                         static_cast<ssize_t>(flight.size());
    }  // closes the connection at once: before the client replies

    // Reads the ClientHello from conn and returns the server's reply to it.
    // The TLS runs over memory BIOs, so that the server reads only what it
    // needs for the flight, never the client's reply.
    std::string first_flight(int conn) {
      const std::unique_ptr<SSL, decltype(&SSL_free)> ssl(
          SSL_new(ctx_.get()), SSL_free
      );
      BIO *in = BIO_new(BIO_s_mem());
      BIO *out = BIO_new(BIO_s_mem());
      if (!ssl || !in || !out) {
        BIO_free(in);
        BIO_free(out);
        return {};
      }
      SSL_set_bio(ssl.get(), in, out);  // ssl owns them from here
      SSL_set_accept_state(ssl.get());
      std::vector<char> buf(16384);
      while (BIO_ctrl_pending(out) == 0) {
        const auto n = ::recv(conn, buf.data(), buf.size(), 0);
        if (n <= 0 || BIO_write(in, buf.data(), static_cast<int>(n)) != n) {
          return {};
        }
        const int ret = SSL_do_handshake(ssl.get());
        if (ret <= 0 && SSL_get_error(ssl.get(), ret) != SSL_ERROR_WANT_READ) {
          return {};
        }
      }
      std::string flight(BIO_ctrl_pending(out), '\0');
      if (BIO_read(out, flight.data(), static_cast<int>(flight.size())) <= 0) {
        return {};
      }
      return flight;
    }

    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx_;
    kmipclient::test::Socket listener_{::socket(AF_INET, SOCK_STREAM, 0)};
    unsigned short port_ = 0;
    bool flight_sent_ = false;
    std::thread thread_;
  };

  // Runs io on a client connected to a TlsTestServer that runs handler.
  bool with_test_server(
      void (*handler)(SSL *), const std::function<bool(NetClientOpenSSL &)> &io
  ) {
    TempDir dir;
    TestCert cert(dir, "server", "IP:127.0.0.1");
    const auto server =
        start_server<kmipclient::test::TlsTestServer>(cert, handler);
    NetClientOpenSSL client(
        "127.0.0.1", server->port(), cert.cert(), cert.key(), cert.cert(), 2000
    );
    client.connect();
    return io(client);
  }

  // Runs io every 10 ms, up to 2 s, until it has failed three times: the
  // call after the first failed one is the one that writes to the closed
  // connection. Returns whether it failed three times.
  bool until_failed(const std::function<bool()> &io) {
    int failed = 0;
    for (int i = 0; i < 200 && failed < 3; ++i) {
      if (!io()) {
        ++failed;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return failed == 3;
  }

  // Runs run() while another thread leaves SIGPIPE unblocked, so that a
  // SIGPIPE sent to the process (as macOS does) and not to the writing
  // thread ends the process too. Returns the exit status for EXPECT_EXIT:
  // 0, 1 when run() reported no failure, 2 when SIGPIPE was left blocked.
  int exit_status(const std::function<bool()> &run) {
    set_sigpipe_blocked(false);  // in case the test process inherited it
    std::promise<void> done;
    std::thread unblocked([finished = done.get_future()] { finished.wait(); });
    const bool reported = run();
    done.set_value();
    unblocked.join();
    sigset_t mask;
    pthread_sigmask(SIG_SETMASK, nullptr, &mask);
    if (sigismember(&mask, SIGPIPE) == 1) {
      return 2;
    }
    return reported ? 0 : 1;
  }

  // Whether a TLS 1.2 handshake with the test certificate succeeds, in
  // memory: the OpenSSL configuration can rule it out (MinProtocol,
  // Protocol, CipherString). The client trusts the certificate, as
  // NetClientOpenSSL does. Throws if the setup fails.
  bool tls12_handshake() {
    TempDir dir;
    TestCert cert(dir, "server", "IP:127.0.0.1");
    using Ctx = std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)>;
    using Ssl = std::unique_ptr<SSL, decltype(&SSL_free)>;
    const Ctx server_ctx(SSL_CTX_new(TLS_server_method()), SSL_CTX_free);
    const Ctx client_ctx(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
    if (!server_ctx || !client_ctx ||
        SSL_CTX_set_max_proto_version(server_ctx.get(), TLS1_2_VERSION) != 1 ||
        SSL_CTX_use_certificate_file(
            server_ctx.get(), cert.cert().c_str(), SSL_FILETYPE_PEM
        ) != 1 ||
        SSL_CTX_use_PrivateKey_file(
            server_ctx.get(), cert.key().c_str(), SSL_FILETYPE_PEM
        ) != 1 ||
        SSL_CTX_load_verify_locations(
            client_ctx.get(), cert.cert().c_str(), nullptr
        ) != 1) {
      throw std::runtime_error("TLS 1.2 probe: context setup failed");
    }
    const Ssl server(SSL_new(server_ctx.get()), SSL_free);
    const Ssl client(SSL_new(client_ctx.get()), SSL_free);
    BIO *server_bio = nullptr;
    BIO *client_bio = nullptr;
    if (!server || !client ||
        BIO_new_bio_pair(&server_bio, 0, &client_bio, 0) != 1) {
      throw std::runtime_error("TLS 1.2 probe: SSL setup failed");
    }
    SSL_set_bio(server.get(), server_bio, server_bio);
    SSL_set_bio(client.get(), client_bio, client_bio);
    SSL_set_accept_state(server.get());
    SSL_set_connect_state(client.get());
    const auto step = [](SSL *ssl) {
      const int ret = SSL_do_handshake(ssl);
      if (ret == 1) {
        return 1;
      }
      const int err = SSL_get_error(ssl, ret);
      return err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE ? 0 : -1;
    };
    for (int i = 0; i < 10; ++i) {
      const int c = step(client.get());
      const int s = step(server.get());
      if (c == 1 && s == 1) {
        return SSL_version(client.get()) == TLS1_2_VERSION;
      }
      if (c < 0 || s < 0) {
        return false;
      }
    }
    return false;
  }

  bool tls12_negotiated() {
    const bool negotiated = tls12_handshake();
    ERR_clear_error();
    return negotiated;
  }

  // The version TlsTestServer and NetClientOpenSSL negotiate, which an
  // OpenSSL configuration (MaxProtocol) can cap; 0 if the server did not
  // finish its handshake.
  int negotiated_version() {
    TempDir dir;
    TestCert cert(dir, "server", "IP:127.0.0.1");
    std::atomic<int> version{0};
    {
      kmipclient::test::TlsTestServer server(cert, [&](SSL *ssl) {
        version = SSL_version(ssl);
      });
      NetClientOpenSSL client(
          "127.0.0.1", server.port(), cert.cert(), cert.key(), cert.cert(), 2000
      );
      client.connect();
      // With TLS 1.3 the client is done before the server's SSL_accept()
      // returns; closing now could make it fail.
      if (!server.wait_for_completed(1)) {
        return 0;
      }
      client.close();
    }
    return version;
  }

}  // namespace

// OpenSSL's writes to a connection the peer has closed must not raise
// SIGPIPE, whose default action ends the process. Each case makes OpenSSL
// write after the connection was closed or reset, in send() or close()
// (connect() and recv(): the next tests), and must report a failure. Each
// runs in a child process, as it needs that default action.
TEST(NetClientOpenSSLTest, PeerCloseDoesNotRaiseSigpipe) {
  const std::vector<std::uint8_t> request(100, 0x42);
  const auto send = [&](NetClientOpenSSL &client) {
    return client.send(request) > 0;
  };
  const struct {
    const char *name;
    std::function<bool()> run;
  } cases[] = {
      {"send",
       [&] {
         return with_test_server(close_at_once, [&](NetClientOpenSSL &client) {
           return until_failed([&] { return send(client); });
         });
       }},
      // The exchange fails and closes the connection.
      {"close", [&] {
         return with_test_server(
             reset_on_request, [&](NetClientOpenSSL &client) {
               kmipclient::IOUtils io(client);
               kmipcore::secure_bytes response;
               try {
                 io.do_exchange(request, response, 1024);
               } catch (const kmipclient::KmipIOException &) {
                 return true;
               }
               return false;
             }
         );
       }},
  };
  for (const auto &c : cases) {
    SCOPED_TRACE(c.name);
    EXPECT_EXIT(std::exit(exit_status(c.run)), testing::ExitedWithCode(0), "");
  }
}

// The same for connect(): the client's Finished gets the connection reset,
// then reading gets EOF and OpenSSL sends an alert.
TEST(NetClientOpenSSLTest, HandshakeAfterPeerCloseDoesNotRaiseSigpipe) {
  if (!tls12_negotiated()) {
    GTEST_SKIP() << "the OpenSSL configuration does not allow TLS 1.2, "
                    "which the test server needs";
  }
  EXPECT_EXIT(
      std::exit(exit_status([] {
        TempDir dir;
        TestCert cert(dir, "server", "IP:127.0.0.1");
        const auto server = start_server<Tls12ServerClosingInHandshake>(cert);
        NetClientOpenSSL client(
            "127.0.0.1",
            server->port(),
            cert.cert(),
            cert.key(),
            cert.cert(),
            2000
        );
        bool reported = false;
        try {
          client.connect();
        } catch (const kmipclient::KmipIOException &) {
          reported = true;
        }
        return reported && server->flight_sent();
      })),
      testing::ExitedWithCode(0),
      ""
  );
}

// The same for recv(): OpenSSL answers a TLS 1.3 KeyUpdate from it.
TEST(NetClientOpenSSLTest, KeyUpdateAfterPeerResetDoesNotRaiseSigpipe) {
  const int version = negotiated_version();
  ASSERT_NE(version, 0) << "the server did not finish the probe handshake";
  if (version != TLS1_3_VERSION) {
    GTEST_SKIP() << "TLS 1.3 was not negotiated (the OpenSSL configuration "
                    "may cap the version); a KeyUpdate needs it";
  }
  EXPECT_EXIT(
      std::exit(exit_status([] {
        return with_test_server(
            reset_after_key_update, [](NetClientOpenSSL &client) {
              const std::vector<std::uint8_t> request(100, 0x42);
              std::vector<std::uint8_t> buf(16);
              return client.send(request) > 0 &&
                     until_failed([&] { return client.recv(buf) > 0; }) &&
                     key_update_sent;
            }
        );
      })),
      testing::ExitedWithCode(0),
      ""
  );
}

  #ifndef SO_NOSIGPIPE
// A caller that blocks SIGPIPE itself gets the signal as before: the client
// leaves the mask alone and does not discard the pending SIGPIPE.
TEST(NetClientOpenSSLTest, SigpipeBlockedByCallerIsLeftPending) {
  EXPECT_EXIT(
      {
        set_sigpipe_blocked(true);
        const bool reported =
            with_test_server(close_at_once, [](NetClientOpenSSL &client) {
              const std::vector<std::uint8_t> request(100, 0x42);
              return until_failed([&] { return client.send(request) > 0; });
            });
        sigset_t pending;
        sigpending(&pending);
        std::exit(reported && sigismember(&pending, SIGPIPE) == 1 ? 0 : 1);
      },
      testing::ExitedWithCode(0),
      ""
  );
}

// A thread whose deferred cancellation is pending when it calls close() is
// cancelled at its next cancellation point, not inside close(): the guard's
// cleanup runs in a noexcept destructor. close() of a client that never
// connected has no other cancellation point.
TEST(NetClientOpenSSLTest, PendingCancellationIsNotActedOnInClose) {
  EXPECT_EXIT(
      {
        set_sigpipe_blocked(false);  // in case the test process inherited it
        pthread_t thread;
        const int created = pthread_create(
            &thread,
            nullptr,
            [](void *) -> void * {
              NetClientOpenSSL client("127.0.0.1", "1", "", "", "", 2000);
              pthread_cancel(pthread_self());
              client.close();
              pthread_testcancel();
              return nullptr;
            },
            nullptr
        );
        if (created != 0) {
          std::exit(3);
        }
        void *result = nullptr;
        pthread_join(thread, &result);
        std::exit(result == PTHREAD_CANCELED ? 0 : 1);
      },
      testing::ExitedWithCode(0),
      ""
  );
}
  #endif

#endif
