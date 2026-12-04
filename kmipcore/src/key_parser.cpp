/* Copyright (c) 2025 Percona LLC and/or its affiliates. All rights reserved.
 *
 * This file is dual licensed under the terms of the Apache 2.0 License and
 * the BSD 3-Clause License. See the LICENSE file in the root of this
 * repository for more information.
 */

#include "kmipcore/key_parser.hpp"

#include "kmipcore/attributes_parser.hpp"
#include "kmipcore/kmip_attribute_names.hpp"
#include "kmipcore/kmip_basics.hpp"
#include "kmipcore/kmip_errors.hpp"

#include <algorithm>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace kmipcore {

  namespace {

    /** The Key Material bytes, without a copy: the Key or Secret built from
     * them makes the only copy, in zeroed-on-free memory. toBytes() would
     * return a plain copy of the key that is never zeroed. */
    std::span<const uint8_t> key_material_bytes(const Element &key_material) {
      const auto *bytes = std::get_if<ByteString>(&key_material.value);
      if (!bytes) {
        throw KmipException(
            KMIP_INVALID_ENCODING, "Key Material is not a byte string."
        );
      }
      return bytes->value;
    }

    // A Symmetric Key may state its algorithm and length twice: in the Key
    // Value's attributes and in the Key Block itself. The algorithms must
    // agree, and the material is checked against each stated length (two
    // lengths may differ for DES and 3DES, with and without parity bits).
    void check_both_key_block_sources(
        std::span<const unsigned char> material,
        int32_t key_format,
        const Attributes &value_attrs,
        const Attributes &block_attrs
    ) {
      constexpr auto unset = cryptographic_algorithm::KMIP_CRYPTOALG_UNSET;
      const auto value_alg = value_attrs.algorithm();
      const auto block_alg = block_attrs.algorithm();
      if (value_alg != unset && block_alg != unset && value_alg != block_alg) {
        throw KmipException(
            KMIP_INVALID_ENCODING,
            "The Symmetric Key's Cryptographic Algorithm is " +
                std::to_string(static_cast<int32_t>(block_alg)) +
                " in its Key Block, but " +
                std::to_string(static_cast<int32_t>(value_alg)) +
                " in its Key Value."
        );
      }
      // Each length is checked with whichever algorithm is stated, which
      // decides whether DES parity sizes apply.
      const auto algorithm = block_alg != unset ? block_alg : value_alg;
      for (const Attributes *source : {&value_attrs, &block_attrs}) {
        Attributes stated;
        stated.set_algorithm(algorithm);
        if (const auto length = source->crypto_length()) {
          stated.set_crypto_length(*length);
        }
        KeyParser::checkSymmetricKeyMaterial(material, key_format, stated);
      }
    }

    // The attributes encapsulated in a Key Value are the object's own (1.4
    // §2.1.4, 2.0 §3.2), and an object has one Unique Identifier, which
    // never changes (1.4 §3.1, 2.0 §4.51): one among them must be the Get
    // response's. Only a Text String names an object; the 2.0 Enumeration
    // and Integer forms refer to other batch items (2.0 Table 130).
    void check_encapsulated_unique_identifier(
        const std::vector<std::shared_ptr<Element>> &value_attrs,
        const std::string &unique_identifier
    ) {
      for (const auto &attribute : value_attrs) {
        std::shared_ptr<Element> value;
        if (attribute->tag == tag::KMIP_TAG_UNIQUE_IDENTIFIER) {
          value = attribute;  // KMIP 2.0
        } else if (attribute->tag == tag::KMIP_TAG_ATTRIBUTE) {
          // KMIP 1.4, with the old name AttributesParser also reads.
          const auto name = attribute->getChild(tag::KMIP_TAG_ATTRIBUTE_NAME);
          if (!name || name->type != Type::KMIP_TYPE_TEXT_STRING ||
              (name->toString() != KMIP_ATTR_NAME_UNIQUE_IDENTIFIER &&
               name->toString() != KMIP_ATTR_NAME_UNIQUE_IDENTIFIER_ALT)) {
            continue;
          }
          value = attribute->getChild(tag::KMIP_TAG_ATTRIBUTE_VALUE);
        } else {
          continue;
        }
        if (!value || value->type != Type::KMIP_TYPE_TEXT_STRING) {
          throw KmipException(
              KMIP_INVALID_ENCODING,
              "The Unique Identifier in the Key Value is not a Text String."
          );
        }
        if (value->toString() != unique_identifier) {
          throw KmipException(
              KMIP_OBJECT_MISMATCH,
              "The Unique Identifier in the Key Value is not the one of the "
              "Get response."
          );
        }
      }
    }

    /** Extract a Key from an element that contains a KeyBlock (Symmetric Key,
     * Private Key, Public Key). */
    Key parse_key_from_key_block_holder(
        const std::shared_ptr<Element> &object_element,
        KeyType key_type,
        const char *type_name,
        const std::string &unique_identifier
    ) {
      auto key_block = object_element->getChild(tag::KMIP_TAG_KEY_BLOCK);
      if (!key_block) {
        throw KmipException(
            KMIP_INVALID_ENCODING,
            std::string("Missing Key Block in ") + type_name + " response."
        );
      }

      auto key_value = key_block->getChild(tag::KMIP_TAG_KEY_VALUE);
      if (!key_value) {
        throw KmipException(
            KMIP_INVALID_ENCODING,
            std::string("Missing Key Value in ") + type_name + " response."
        );
      }

      auto key_material = key_value->getChild(tag::KMIP_TAG_KEY_MATERIAL);
      if (!key_material) {
        throw KmipException(
            KMIP_INVALID_ENCODING,
            std::string("Missing Key Material in ") + type_name + " response."
        );
      }

      // REQUIRED in a Key Block (KMIP 1.4 §2.1.3 Table 7, 2.0 §3.1).
      auto key_format = key_block->getChild(tag::KMIP_TAG_KEY_FORMAT_TYPE);
      if (!key_format) {
        throw KmipException(
            KMIP_INVALID_ENCODING,
            std::string("Missing Key Format Type in ") + type_name +
                " response."
        );
      }
      // Transparent Key Format Types hold a structure of key components
      // (1.4 §2.1.7), which this library does not convert to bytes.
      if (key_material->asStructure()) {
        throw KmipException(
            KMIP_NOT_IMPLEMENTED,
            std::string("Key Material of the ") + type_name +
                " is a structure (Key Format Type " +
                std::to_string(key_format->toEnum()) +
                "); only byte-string Key Format Types are supported."
        );
      }

      const auto kv = key_material_bytes(*key_material);

      // Attributes encapsulated with the key material: Attribute structures
      // in KMIP 1.4 (§2.1.4, Table 8), one Attributes structure of typed
      // attributes in KMIP 2.0 (§3.2, Table 13).
      auto value_attrs = key_value->getChildren(tag::KMIP_TAG_ATTRIBUTE);
      if (const auto attributes = key_value->getChild(tag::KMIP_TAG_ATTRIBUTES);
          attributes && attributes->asStructure()) {
        const auto &typed = attributes->asStructure()->items;
        value_attrs.insert(value_attrs.end(), typed.begin(), typed.end());
      }
      check_encapsulated_unique_identifier(value_attrs, unique_identifier);
      Attributes key_attrs = AttributesParser::parse(value_attrs);

      // Algorithm and Length may also appear directly in the Key Block
      // (1.4 §2.1.3 Table 7, 2.0 §3.1).
      Attributes block_attrs;
      if (auto alg_elem =
              key_block->getChild(tag::KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM)) {
        block_attrs.set_algorithm(
            checked_cryptographic_algorithm(alg_elem->toEnum())
        );
      }
      if (auto len_elem =
              key_block->getChild(tag::KMIP_TAG_CRYPTOGRAPHIC_LENGTH)) {
        block_attrs.set_crypto_length(len_elem->toInt());
      }

      if (key_type == KeyType::SYMMETRIC_KEY) {
        check_both_key_block_sources(
            kv, key_format->toEnum(), key_attrs, block_attrs
        );
      }
      // The Key Block's own fields win: the checks above passed both.
      if (block_attrs.algorithm() !=
          cryptographic_algorithm::KMIP_CRYPTOALG_UNSET) {
        key_attrs.set_algorithm(block_attrs.algorithm());
      }
      if (const auto length = block_attrs.crypto_length()) {
        key_attrs.set_crypto_length(*length);
      }

      Key key(kv, key_type, std::move(key_attrs));
      key.set_key_format(key_format->toEnum());
      return key;
    }

  }  // anonymous namespace

  void KeyParser::checkSymmetricKeyMaterial(
      std::span<const unsigned char> material,
      int32_t key_format,
      const Attributes &attributes
  ) {
    if (material.empty()) {
      throw KmipException(
          KMIP_INVALID_ENCODING, "Key Material of the Symmetric Key is empty."
      );
    }
    const auto length = attributes.crypto_length();
    if (key_format != KMIP_KEYFORMAT_RAW || !length.has_value()) {
      return;
    }
    // 64-bit: the length comes from the server and may be anything.
    const int64_t stated = *length;
    const auto bits = static_cast<int64_t>(material.size()) * 8;
    // DES and 3DES material may carry a parity bit in each byte (1.4
    // §2.1.3, 2.0 §3.1: "3DES keys are typically from 112 to 192 bits"):
    // one 8-byte component for DES, two or three for 3DES.
    struct ParitySize {
      cryptographic_algorithm algorithm;
      int64_t stated;
      int64_t bits;
    };
    static constexpr ParitySize parity_sizes[] = {
        {cryptographic_algorithm::KMIP_CRYPTOALG_DES, 56, 64},
        {cryptographic_algorithm::KMIP_CRYPTOALG_TRIPLE_DES, 112, 128},
        {cryptographic_algorithm::KMIP_CRYPTOALG_TRIPLE_DES, 168, 192},
    };
    const auto algorithm = attributes.algorithm();
    if (bits == stated ||
        std::ranges::any_of(parity_sizes, [&](const ParitySize &p) {
          return p.algorithm == algorithm && p.stated == stated &&
                 p.bits == bits;
        })) {
      return;
    }
    throw KmipException(
        KMIP_INVALID_ENCODING,
        "Key Material of the Symmetric Key has " + std::to_string(bits) +
            " bits, but its Cryptographic Length is " + std::to_string(stated) +
            "."
    );
  }

  Key KeyParser::parseGetKeyResponse(const GetResponseBatchItem &item) {
    return parseResponse(item.getResponsePayload(), item.getUniqueIdentifier());
  }

  std::optional<int32_t>
      KeyParser::keyFormatType(const GetResponseBatchItem &item) {
    const auto object = item.getObjectElement();
    const auto key_block =
        object ? object->getChild(tag::KMIP_TAG_KEY_BLOCK) : nullptr;
    const auto key_format =
        key_block ? key_block->getChild(tag::KMIP_TAG_KEY_FORMAT_TYPE)
                  : nullptr;
    if (!key_format) {
      return std::nullopt;
    }
    return key_format->toEnum();
  }

  Secret KeyParser::parseGetSecretResponse(const GetResponseBatchItem &item) {
    if (item.getObjectType() != KMIP_OBJTYPE_SECRET_DATA) {
      throw KmipException(
          KMIP_REASON_INVALID_DATA_TYPE, "Secret data expected in Get response."
      );
    }

    auto object = item.getObjectElement();
    if (!object) {
      throw KmipException(
          KMIP_INVALID_ENCODING, "Missing Secret Data object in response."
      );
    }

    auto secret_type = object->getChild(tag::KMIP_TAG_SECRET_DATA_TYPE);
    auto key_block = object->getChild(tag::KMIP_TAG_KEY_BLOCK);
    if (!secret_type || !key_block) {
      throw KmipException(
          KMIP_INVALID_ENCODING, "Secret data key block format mismatch"
      );
    }

    auto key_format = key_block->getChild(tag::KMIP_TAG_KEY_FORMAT_TYPE);
    if (!key_format || (key_format->toEnum() != KMIP_KEYFORMAT_OPAQUE &&
                        key_format->toEnum() != KMIP_KEYFORMAT_RAW)) {
      throw KmipException(
          KMIP_OBJECT_MISMATCH, "Secret data key block format mismatch"
      );
    }

    auto key_value = key_block->getChild(tag::KMIP_TAG_KEY_VALUE);
    if (!key_value) {
      throw KmipException(KMIP_INVALID_ENCODING, "Missing secret key value.");
    }

    auto key_material = key_value->getChild(tag::KMIP_TAG_KEY_MATERIAL);
    if (!key_material) {
      throw KmipException(
          KMIP_INVALID_ENCODING, "Missing secret key material."
      );
    }

    Secret secret;
    secret.set_value(key_material_bytes(*key_material));
    secret.set_secret_type(checked_secret_data_type(secret_type->toEnum()));
    return secret;
  }

  Key KeyParser::parseResponse(
      const std::shared_ptr<Element> &payload,
      const std::string &unique_identifier
  ) {
    if (payload == nullptr) {
      throw KmipException(KMIP_INVALID_ENCODING, "Missing response payload.");
    }

    auto object_type = payload->getChild(tag::KMIP_TAG_OBJECT_TYPE);
    if (!object_type) {
      throw KmipException(
          KMIP_INVALID_ENCODING, "Missing Object Type in Get response."
      );
    }

    // Map KMIP object type to wrapper tag, KeyType, and human-readable name.
    struct ObjectTypeMapping {
      int32_t obj_type;
      int32_t wrapper_tag;
      KeyType key_type;
      const char *name;
    };
    static constexpr ObjectTypeMapping mappings[] = {
        {KMIP_OBJTYPE_SYMMETRIC_KEY,
         KMIP_TAG_SYMMETRIC_KEY,
         KeyType::SYMMETRIC_KEY,
         "Symmetric Key"},
        {KMIP_OBJTYPE_PRIVATE_KEY,
         KMIP_TAG_PRIVATE_KEY,
         KeyType::PRIVATE_KEY,
         "Private Key"},
        {KMIP_OBJTYPE_PUBLIC_KEY,
         KMIP_TAG_PUBLIC_KEY,
         KeyType::PUBLIC_KEY,
         "Public Key"},
    };

    const auto obj_type_val = object_type->toEnum();

    for (const auto &m : mappings) {
      if (obj_type_val != m.obj_type) {
        continue;
      }

      auto object_element = payload->getChild(static_cast<Tag>(m.wrapper_tag));
      if (!object_element) {
        throw KmipException(
            KMIP_INVALID_ENCODING,
            std::string("Missing ") + m.name + " object in Get response."
        );
      }

      // Symmetric keys require RAW format
      if (m.obj_type == KMIP_OBJTYPE_SYMMETRIC_KEY) {
        auto key_block = object_element->getChild(tag::KMIP_TAG_KEY_BLOCK);
        if (key_block) {
          auto key_format = key_block->getChild(tag::KMIP_TAG_KEY_FORMAT_TYPE);
          if (!key_format || key_format->toEnum() != KMIP_KEYFORMAT_RAW) {
            throw KmipException(
                KMIP_INVALID_ENCODING, "Invalid response object format."
            );
          }
        }
      }

      return parse_key_from_key_block_holder(
          object_element, m.key_type, m.name, unique_identifier
      );
    }

    if (obj_type_val == KMIP_OBJTYPE_CERTIFICATE) {
      throw KmipException(
          KMIP_NOT_IMPLEMENTED,
          "Certificate object type parsing is not yet supported."
      );
    }

    throw KmipException(
        KMIP_NOT_IMPLEMENTED,
        std::string("Unsupported object type: ") + std::to_string(obj_type_val)
    );
  }

}  // namespace kmipcore
