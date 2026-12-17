Unreleased

    NetClient::TlsProtocolOptions sets the minimum TLS version, the key
    exchange groups, the TLS 1.3 cipher suites and the signature algorithms
    of the handshake, in place of the system OpenSSL configuration
    (PG-2930). The minimum version only raises the system minimum; the
    lists replace the system lists. NetClientOpenSSL, the Kmip constructor
    and Kmip::create_shared() take it as a new last argument,
    NetClient::set_tls_protocol() and tls_protocol() set and return it, and
    KmipClientPool::Config has a tls_protocol field. Its default, all fields
    empty, keeps the system settings. A value OpenSSL rejects makes
    connect() throw KmipIOException.

    Register and Locate can send the Name Type of the Name attribute, and
    Get and Get Attributes return it (PS-12045). Create still sends
    Uninterpreted Text String:
    - op_register_key(), op_register_secret() and op_locate_by_name() take
      a trailing name_type argument. Its default, Uninterpreted Text
      String, is what they always sent, so calls compile unchanged; a
      pointer to one of these member functions has a new type. Locate
      matches the whole Name (KMIP 1.4 section 4.9, 2.0 section 6.1.27),
      so an object registered with a URI name is found by a Locate with
      the URI type. PyKMIP stores every Name as Uninterpreted Text String:
      there it is found only with the default type.
    - Attributes::name_type() returns the Name Type of the Name whose
      value get("Name") returns, for the objects of op_get_key(),
      op_get_secret() and op_get_attributes(). With several Names it is the
      type of the last one, as get("Name") is its value. A Name Type that
      is not an Enumeration, a defined value or an extension (8XXXXXXX) is
      left unknown. Setting or removing "Name" clears it;
      set_name_type() sets it for a string "Name"; as_string_map() does
      not show it.
    - kmipcore's RegisterKeyRequest, RegisterSecretRequest and
      LocateRequest take the same trailing argument after the protocol
      version.

    NetClientOpenSSL accepts any IPv6 zone ID that is not empty and has no
    '/', ']', ':', ASCII space or ASCII control character, such as
    "[fe80::1%kmip+lan]". Zone IDs were checked as host names, so interface
    names with other characters were refused (ENG-1287).

    NetClientOpenSSL sets SSL_OP_CLEANSE_PLAINTEXT (OpenSSL 3.0 and later):
    OpenSSL zeroes each decrypted TLS record in its read buffer once it has
    been read, and the buffer again when the connection is freed, so
    responses no longer stay in OpenSSL's memory after the library has
    copied them into its own zeroed-on-free buffers.

    The Kmip facade (constructor and Kmip::create_shared()) verifies the
    server certificate chain and host name by default, like NetClientOpenSSL
    and KmipClientPool: the default of its tls_verification parameter is
    {true, true} instead of {false, false}. Both checks now refuse a server
    ("certificate verify failed"):
    - a certificate that does not chain to server_ca is refused unless the
      caller passes {false, false} (development only);
    - a trusted certificate that does not match the host is refused unless
      the caller connects by a name the certificate holds, or passes
      {true, false}. The usual case is connecting by IP address to a server
      whose certificate has only DNS names.
    The error now also gives OpenSSL's reason, for example "verification
    error: IP address mismatch", so the two cases can be told apart. The
    examples that use the facade (example_create_aes,
    example_register_secret, example_query_server_info,
    example_supported_versions) now verify the server too.
    example_create_aes, example_register_secret and example_get_tls_verify
    report a failed connection instead of aborting.

    kmipcore changes the TTLV value types: TextString,
    ByteString and BigInteger hold their bytes in zeroed-on-free storage
    (kmipcore::secure_string and secure_bytes) instead of std::string and
    std::vector<uint8_t>. Code that reads or builds these members directly
    must change; Element::stringView() and Element::bytesView() return the
    value without a copy, toString() and toBytes() still return plain copies.
    Element::createByteString() and createBigInteger() take
    std::span<const uint8_t> or a braced list of bytes instead of
    const std::vector<uint8_t>&; calls with a vector still compile.
    kmipcore::secure_string is now a class derived from std::basic_string
    (it was an alias): its destructor, move constructors and assignments,
    assign() from an rvalue and swap() also zero the buffer inside the
    object that holds short values, which the allocator never sees; so does
    its iterator-range constructor when reading the range throws. swap()
    and the free swap() also take the base-class reference that the
    inherited mutators return. Moving
    from a secure_string::base_type rvalue wipes that string too; a
    std::string is copied and left as it was. New:
    secure_string::wipe() and std::hash<secure_string>. Source changes: do
    not destroy or slice a secure_string through its base class; operator+
    and substr() return the plain base string (build sensitive text with
    append() or += on a named secure_string, not with a chain of +); the
    inherited mutators
    (append(), operator+= ...) return a reference to the base class; there
    is no std::formatter for it (format std::string_view(s) instead).
    RequestHeader::setPassword() accepts a view into the current password.

    timeout_ms bounds each request/response exchange as a whole, not each
    socket read: an exchange fails with KmipIOException ("timed out") when it
    has not completed timeout_ms after it started. So timeout_ms must cover
    the largest expected response; the NetClientOpenSSL default stays 500 ms.
    Reconnecting after a failed exchange has its own timeout_ms.
    New: NetClient::set_io_deadline() (virtual), io_deadline() and
    timeout_ms(). NetClient::is_connected() is now virtual. A custom
    NetClient should not block past io_deadline() in send() and recv(), and
    its connect() and close() must keep m_isConnected up to date: the client
    now calls connect() before an exchange when is_connected() is false. One
    that wraps another NetClient should override set_io_deadline() to call
    the base version and forward the deadline, and is_connected() to return
    the wrapped client's state.
    NetClientOpenSSL::send() and recv() clear the thread's OpenSSL error
    queue, and throw without transferring anything once the deadline has
    passed. NetClientOpenSSL::send() writes at most one TLS record (16 KiB)
    per call and returns the number of bytes written; IOUtils already sends
    the rest in further calls.
    NetClient has a new data member and new virtual functions, so code built
    against an earlier version must be rebuilt.

    op_get_key, op_get_secret and op_get_attributes reject a Get or Get
    Attributes response whose Unique Identifier is not a Text String or is
    not exactly the requested id (KmipException, code KMIP_OBJECT_MISMATCH
    for another id). A server that answers with another spelling of the id
    (e.g. normalised case) now fails. New:
    kmipcore::GetAttributesResponseBatchItem::getUniqueIdentifier().
    Raw symmetric key material must match the Cryptographic Length stated
    in the Key Block (checked by KeyParser::parseGetKeyResponse()) and in
    the attributes (checked by op_get_key); for DES and 3DES, with or
    without the parity bits. Empty key material, and in op_get_key a Raw
    symmetric key with no stated length, are rejected. A key registered
    elsewhere with a length that does not match its material can no longer
    be fetched. New: kmipcore::KeyParser::checkSymmetricKeyMaterial().
    op_get_key also rejects a symmetric key whose Key Block and attributes
    name different Cryptographic Algorithms (KMIP_INVALID_ENCODING), and
    skips a re-fetch in a preferred Key Format Type that returns another
    type of object, keeping the key it got first.
    KeyParser now also reads the KMIP 2.0 Attributes structure in a Key
    Value (2.0 §3.2), so a length stated only there is found. When the Key
    Block and its Key Value both state an algorithm or a length, the
    algorithms must agree and the material must match each length. The
    parity sizes are accepted only as one 8-byte DES component, or two or
    three 3DES components, and, when the Key Block or its Key Value states
    a length, only when one of them also states the algorithm. A Unique
    Identifier attribute in a Get Attributes response must also be the
    requested id, and one in a key's Key Value must be the Get response's
    (KMIP_OBJECT_MISMATCH; a value that is not a Text String is
    KMIP_INVALID_ENCODING). Secret Data's Key Value attributes are not
    read, so they are not checked. A preferred-format re-fetch that
    returns an object type kmipcore does not decode (e.g. an Opaque
    Object) is skipped too.

    NetClientOpenSSL::connect(), and so Kmip and KmipClientPool, accepts as
    the host only a host name or an IP address, without a port; an IPv6
    address may be in brackets. For anything else it throws KmipIOException
    before connecting, whatever the TLS options:
    - an empty host ("KMIP server host name must not be empty"), and hosts
      that name no host, such as ":", ":5696", "[]" and "*", which OpenSSL
      used to connect to the local host;
    - hosts OpenSSL cannot parse, such as "a:b:c", "[" and "[::1", which it
      also connected to the local host;
    - a host with a port, such as "kms.example:5696". OpenSSL took the
      name from it, the port parameter overrode its port, and the host name
      check failed on it, so it worked only without that check;
    - a name with a character other than letters, digits, '-', '.' and
      '_', such as "kms example" or "kms.example/keys", and an IPv6 address
      that inet_pton() refuses, such as "::ffff:127.0.0.1 ", or with a
      leading zero in its IPv4 part, such as "::ffff:010.0.0.1";
    - an IPv4 address in any form other than four decimal octets, such as
      "0177.0.0.1", which the socket read as 127.0.0.1 but the certificate
      check as 177.0.0.1, "0x7f.0.0.1" or "127.1", and other names of only
      digits and dots, such as "08.0.0.1", which the certificate check read
      as 8.0.0.1;
    - through NetClientOpenSSL and KmipClientPool::Config, which take a
      std::string, a host with a NUL byte (Kmip takes a const char *).
    A bare IPv6 address such as "::1" now connects to that address; OpenSSL
    could not parse it and connected to the local host. "[::1]" now passes
    the host name check against an IP:::1 certificate; the brackets used to
    be part of the name that was checked. An IPv6 address may have a zone
    ID, such as "[fe80::1%eth0]"; the certificate is checked against the
    address without it. The certificate is checked against an IP address,
    without SNI, only for an IPv6 address or four decimal octets; with
    OpenSSL 1.1.1 a DNS name such as "10.0.0.1.example" was checked as
    the IP address 10.0.0.1.

Oct, 2026 Version 0.4.0

    Key reading, writing and generation moved out of the Key classes into the
    new "kmiputil" library (KeyReader, KeyWriter, KeyGenerator).
    Removed: SymmetricKey::aes_from_hex/aes_from_base64/aes_from_value/
    generate_aes and PEMReader; see kmiputil/README.md for the replacements.
    New: writing keys as hex, Base64 and PEM.
    Fixed: keys read from PEM got Name = true instead of their name; reading
    an encrypted private key could prompt for a passphrase on the terminal;
    a private key read from PEM was registered as PKCS#8 but held PKCS#1/SEC1
    bytes, with the DER encoding's size as its Cryptographic Length.
    Register sends Cryptographic Algorithm and Length only as a pair, as KMIP
    requires (1.4 §2.1.3): never the encoding's size as an asymmetric key's
    length, never a length without an algorithm, and no 2.0-only algorithm
    (e.g. Ed25519) over KMIP 1.x. Registering a symmetric key without a
    Cryptographic Algorithm (defined in the client's KMIP version) now throws
    instead of sending a Key Block KMIP does not allow.
    Requires kmipcore 0.3.0.
    op_get_key asks for private keys as PKCS#8 and public keys as X.509 when
    the server's default differs; it used to take any format as PKCS#8/X.509
    bytes, and threw for EC keys a server returned as a Transparent
    structure. A server that cannot convert keeps its own byte format.
    This costs up to two extra requests per asymmetric key fetched in
    another format (none for symmetric keys); see README.
    New: Key::key_format(), the Key Format Type of value(), which Register
    declares.
    Stricter: a key in a Get response whose Key Block has no Key Format Type
    (REQUIRED by KMIP 1.4 §2.1.3) is rejected; only symmetric keys were
    checked before.

Mar, 2026 Version 0.2.0

    Interface optimization
    Test suite update;
    Now it uses completely new low-level KMIP protocol implementation from "kmipcore" library,
    instead of old "libkmip" code.

Dec, 2025 Version 0.1.1

    Interface optimization 
    Test suite added
    Bugs fixed

Apr, 2025 Version 0.1.0

    Initial implementation of all functionality available in "kmippp"
