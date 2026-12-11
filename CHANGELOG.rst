=========
Changelog
=========
Unreleased
~~~~~~~~~~

* kmipcore and kmipclient are built only with KMIP_BUILD_KMIPCLIENT=ON
  (default OFF), as they need C++20. By default only libkmip and kmippp
  are built and installed. The kmippp tests need KMIP_BUILD_KMIPCLIENT=ON
  and BUILD_TESTS=ON.
* kmippp::context takes two more parameters, verify_peer (default true)
  and verify_hostname (default false). With verify_peer, the TLS handshake
  checks that the server certificate chains to ca_cert_fn; before, any
  server certificate was accepted. Callers that relied on that pass false.
  verify_hostname also checks the certificate against server_address (DNS
  name or IP address) and requires verify_peer; without it, any
  certificate from the CA is accepted (kmipclient checks the name by
  default). SNI is sent for DNS names, without a final dot. A failed
  handshake reports the certificate verification error.
* kmippp::context accepts an IPv6 server_address in brackets ("[::1]")
  or without them ("::1"), and refuses one that is neither a host name
  nor an IP address, such as "127.1" or "host:5696" (the port is a
  parameter of its own). Before, OpenSSL refused a bare IPv6 address and
  kmippp::context connected to the local host.
* kmippp::context checks the results of BIO_set_conn_hostname() and
  BIO_set_conn_port(), and fails instead of connecting to the local host
  when OpenSSL refuses either. This is defence in depth: OpenSSL takes
  every host that passes the server_address check, and refuses a port
  only when out of memory.
* kmip_bio_revoke() and kmip_bio_get_secret() clear the context's buffer
  before kmip_destroy() on their error paths, so that kmip_destroy() no
  longer writes to the freed encoding buffer, e.g. when the response
  cannot be decoded. kmip_bio_get_secret() returns
  KMIP_MEMORY_ALLOC_FAILED when it cannot grow the response buffer, and
  kmip_bio_revoke() returns KMIP_ERROR_BUFFER_FULL, not
  KMIP_TAG_MISMATCH, for a truncated response.
* The kmip_bio_* functions read the response until it is complete, as a
  TLS BIO returns at most one record per read; before, a response larger
  than one record failed with KMIP_IO_FAILURE. They return
  KMIP_MALFORMED_RESPONSE for a negative response length, and
  KMIP_EXCEED_MAX_MESSAGE_SIZE for one whose response size would not fit
  in an int.
* A failed operation's response may omit the Result Message. Its Result
  Message is copied to the context's error message up to
  error_message_size, and to the last result without writing past it.
* kmip_bio_get_secret(), kmip_bio_get_symmetric_key() and
  kmip_bio_get_symmetric_key_with_context() return KMIP_OBJECT_MISMATCH
  for a Key Value sent as a Byte String.
* The kmip_bio_* functions that read a response share one reader. They
  all return KMIP_MEMORY_ALLOC_FAILED when they cannot grow the response
  buffer.
* kmip_bio_get_symmetric_key_with_context() no longer leaves the
  context's buffer pointing to freed memory on its error paths.
* kmip_bio_locate_with_context() frees its request when reading the
  response fails.
* kmip_decode_int32_be() no longer shifts into the sign bit of an int.
* A WITH_UBSAN CMake option builds with UndefinedBehaviorSanitizer; any
  finding aborts.
* kmippp::context refuses a server_port that is not a decimal number from
  1 to 65535. Before, OpenSSL passed it to getaddrinfo(), which took
  service names and numbers above 65535 ("71232" connected to port 5696),
  and anything after a NUL byte was dropped.
* Long Integer and Date-Time values with the top bit set are decoded,
  and Item Lengths counted, without a signed shift into the sign bit.
  Counting items no longer counts one whose Item Length wraps to 0 when
  padded, and a Text or Byte String with an Item Length above INT_MAX
  returns KMIP_INVALID_LENGTH instead of passing the buffer check.

0.3.3 - July 2025 
~~~~~~~~~~~~~~~~~~~~~~
* The register secret operation usage mask fixed, works Fortanix server
* The get secret operation key format type fixed, works Fortanix server

0.3.2: -- May 2025
~~~~~~~~~~~~~~~~~~~~~
0.3.1:
0.3.0:

* locate_secrets_* operations added to kmippp
* Fix of key registration with HashiCorp Vault

0.3.0 - March 19, 2025
~~~~~~~~~~~~~~~~~~~~~~~

* Add implementation of REVOKE operation
* Add implementation of REGISTER and GET operations for SECRET data type
* Better server-side message handling

.. _v0.2.0:

0.2.0 - March 17, 2025
~~~~~~~~~~~~~~~~~~~~~~

* Add libkmip_version.h to track the library versions
* Add fix of bug with double memory freeing in case of an error
* Add fix of a bug of ignoring server side error
* Slightly better error messages
* Add implementation of ACTIVATE operation in kmip_bio and in kmippp libraries
* Other earlier updates and fixes, please see git log

.. _v0.2:

0.2 - July 12, 2019
~~~~~~~~~~~~~~~~~~~

* Add the BSD 3-clause license to the library
* Add KMIP 2.0 attributes
* Add deep copy utilities for all attribute types
* Upgrade Create support to enable KMIP 2.0 encodings
* Upgrade the unit test suite to use intelligent test tracking
* Upgrade the linked list to support enqueue and double linkage
* Fix an implicit infinite loop in the test suite application
* Fix a usage issue when passing no args to the demo applications
* Fix Travis CI config to redirect OpenSSL install logs to a file 

.. _v0.1:

0.1 - November 15, 2018
~~~~~~~~~~~~~~~~~~~~~~~

* Initial release
* Add encoding/decoding support for Symmetric/Public/Private Keys
* Add encoding/decoding support for Create/Get/Destroy operations
* Add KMIP 1.0 - 1.4 support for all supported KMIP structures
* Add an OpenSSL BIO client to securely connect to KMIP servers
* Add demo applications that show how to use the client API
* Add a unit test suite that covers the encoding/decoding library
* Add library documentation built and managed by Sphinx
* Add a Makefile that can build/install static/shared libraries

.. _`master`: https://github.com/OpenKMIP/libkmip/

