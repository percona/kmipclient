/* Copyright (c) 2026 Percona LLC and/or its affiliates. All rights reserved.
 *
 * This file is dual licensed under the terms of the Apache 2.0 License and
 * the BSD 3-Clause License. See the LICENSE file in the root of this
 * repository for more information.
 */

// The Name Type that KmipClient's Register, Locate and Create requests send
// (KMIP 1.4 §3.2, 2.0 §4.32), with and without the name_type argument.

#include "TestKeys.hpp"
#include "kmipclient/KmipClient.hpp"
#include "kmipclient/NetClient.hpp"
#include "kmipcore/kmip_basics.hpp"
#include "kmipcore/kmip_enums.hpp"
#include "kmipcore/kmip_errors.hpp"
#include "kmipcore/kmip_protocol.hpp"
#include "kmipcore/secret.hpp"

#include <cstdint>
#include <functional>
#include <gtest/gtest.h>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace {

  using kmipclient::KmipClient;
  using kmipcore::Element;
  using kmipcore::name_type;

  // Keeps the request and gives no response, so the operation fails after
  // sending it.
  class RequestRecorder final : public kmipclient::NetClient {
  public:
    RequestRecorder()
      : NetClient("host", "5696", "c.pem", "c.key", "ca.pem", 1000) {}
    bool connect() override {
      m_isConnected = true;
      return true;
    }
    void close() override { m_isConnected = false; }
    int send(std::span<const std::uint8_t> data) override {
      request.insert(request.end(), data.begin(), data.end());
      return static_cast<int>(data.size());
    }
    int recv(std::span<std::uint8_t>) override { return 0; }

    std::vector<std::uint8_t> request;
  };

  // Every Name Type under element, at any depth.
  void collect_name_types(
      const std::shared_ptr<Element> &element, std::vector<int32_t> &out
  ) {
    if (element->tag == kmipcore::tag::KMIP_TAG_NAME_TYPE) {
      out.push_back(element->toEnum());
    }
    if (const auto *structure = element->asStructure(); structure != nullptr) {
      for (const auto &child : structure->items) {
        collect_name_types(child, out);
      }
    }
  }

  // The Name Types of the request that op sends.
  std::vector<int32_t> sent_name_types(
      kmipcore::ProtocolVersion version,
      const std::function<void(KmipClient &)> &op
  ) {
    RequestRecorder recorder;
    KmipClient client(recorder, {}, version);
    EXPECT_THROW(op(client), kmipcore::KmipException);
    std::size_t offset = 0;
    const auto request = Element::deserialize(recorder.request, offset);
    std::vector<int32_t> types;
    collect_name_types(request, types);
    return types;
  }

}  // namespace

TEST(NameTypeRequestTest, RequestsSendTheNameType) {
  const std::vector<unsigned char> key_bytes(32, 0x5A);
  const auto key = kmipclient_test::aes_key(key_bytes);
  const kmipcore::Secret secret(
      std::vector<unsigned char>{'s'},
      kmipcore::secret_data_type::KMIP_SECDATA_PASSWORD
  );
  constexpr auto text =
      static_cast<int32_t>(name_type::KMIP_NAME_UNINTERPRETED_TEXT_STRING);
  constexpr auto uri = static_cast<int32_t>(name_type::KMIP_NAME_URI);
  const auto symmetric = kmipcore::object_type::KMIP_OBJTYPE_SYMMETRIC_KEY;
  const struct {
    const char *what;
    std::function<void(KmipClient &)> op;
    int32_t type;
  } cases[] = {
      {"register key",
       [&](KmipClient &c) { (void) c.op_register_key("n", "g", key); },
       text},
      {"register key, URI",
       [&](KmipClient &c) {
         (void) c.op_register_key("n", "g", key, name_type::KMIP_NAME_URI);
       },
       uri},
      {"register secret",
       [&](KmipClient &c) { (void) c.op_register_secret("n", "g", secret); },
       text},
      {"register secret, URI",
       [&](KmipClient &c) {
         (void) c.op_register_secret(
             "n", "g", secret, name_type::KMIP_NAME_URI
         );
       },
       uri},
      {"locate",
       [&](KmipClient &c) { (void) c.op_locate_by_name("n", symmetric); },
       text},
      {"locate, URI",
       [&](KmipClient &c) {
         (void) c.op_locate_by_name("n", symmetric, name_type::KMIP_NAME_URI);
       },
       uri},
      {"create",
       [](KmipClient &c) { (void) c.op_create_aes_key("n", "g"); },
       text},
  };
  for (const auto version :
       {kmipcore::KMIP_VERSION_1_4, kmipcore::KMIP_VERSION_2_0}) {
    for (const auto &c : cases) {
      SCOPED_TRACE(
          std::string(c.what) + ", KMIP " + std::to_string(version.getMajor())
      );
      EXPECT_EQ(sent_name_types(version, c.op), std::vector<int32_t>{c.type});
    }
  }
}
