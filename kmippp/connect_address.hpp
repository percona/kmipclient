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

#ifndef KMIPPP_CONNECT_ADDRESS_HPP
#define KMIPPP_CONNECT_ADDRESS_HPP

#include <openssl/bio.h>

#include <string>

namespace kmippp::detail {

// Sets the host and port that a connect BIO connects to, and throws
// core_error when OpenSSL refuses either: BIO_do_connect() would then
// connect to the local host. Defence in depth: kmippp::context passes only
// hosts that OpenSSL takes, and BIO_set_conn_port() fails only when out of
// memory.
void set_connect_address(BIO *bio, const std::string &address,
                         const std::string &port);

}  // namespace kmippp::detail

#endif /* KMIPPP_CONNECT_ADDRESS_HPP */
