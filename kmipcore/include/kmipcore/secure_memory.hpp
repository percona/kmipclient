/* Copyright (c) 2026 Percona LLC and/or its affiliates. All rights reserved.
 *
 * This file is dual licensed under the terms of the Apache 2.0 License and
 * the BSD 3-Clause License. See the LICENSE file in the root of this
 * repository for more information.
 */

#ifndef KMIPCORE_SECURE_MEMORY_HPP
#define KMIPCORE_SECURE_MEMORY_HPP

#include <algorithm>
#include <cstddef>
#include <functional>
#include <iterator>
#include <memory>
#include <new>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace kmipcore {

  /**
   * @brief Overwrite @p n bytes at @p p with zeros in a way the compiler is
   *        not permitted to optimize away.
   *
   * Plain std::memset on a buffer that is about to be freed is a textbook
   * dead-store elimination target: the optimizer sees the memory is never read
   * again and removes the write, leaving secrets in place. secure_clear routes
   * through a platform "explicit" zeroing primitive when available and falls
   * back to a volatile write loop otherwise, so the store always happens.
   *
   * kmipcore intentionally does not depend on OpenSSL, so this does not use
   * OPENSSL_cleanse.
   */
  void secure_clear(void *p, std::size_t n) noexcept;

  /**
   * @brief Allocator that scrubs memory before handing it back to the runtime.
   *
   * Drop-in for the default std::allocator except that deallocate() runs
   * @ref secure_clear over the whole block first. Compose it with the standard
   * containers to get storage whose contents never survive the container:
   * reallocation on growth, moves, and destruction all pass through
   * deallocate() and therefore zero the freed bytes.
   */
  template<typename T> struct secure_allocator {
    using value_type = T;

    secure_allocator() noexcept = default;

    template<typename U>
    secure_allocator(const secure_allocator<U> & /*other*/) noexcept {}

    template<typename U> struct rebind {
      using other = secure_allocator<U>;
    };

    [[nodiscard]] T *allocate(std::size_t n) {
      if (n > (static_cast<std::size_t>(-1) / sizeof(T))) {
        throw std::bad_alloc();
      }
      return static_cast<T *>(::operator new(n * sizeof(T)));
    }

    void deallocate(T *p, std::size_t n) noexcept {
      if (p != nullptr) {
        secure_clear(p, n * sizeof(T));
        ::operator delete(p);
      }
    }
  };

  template<typename T, typename U>
  bool operator==(
      const secure_allocator<T> & /*a*/, const secure_allocator<U> & /*b*/
  ) noexcept {
    return true;
  }

  template<typename T, typename U>
  bool operator!=(
      const secure_allocator<T> & /*a*/, const secure_allocator<U> & /*b*/
  ) noexcept {
    return false;
  }

  /** @brief Byte buffer whose storage is zeroed when freed. */
  using secure_bytes =
      std::vector<unsigned char, secure_allocator<unsigned char>>;

  /**
   * @brief String whose storage is zeroed when it is released.
   *
   * A std::basic_string with @ref secure_allocator. The destructor, moves
   * and swap() also zero the short-string buffer inside the object, which
   * the allocator never sees, and moves wipe the string they take the value
   * from. clear() and shorter assignments may leave old bytes until then;
   * wipe() empties the string and zeroes it at once.
   *
   * Strings of the base class are not wiped. For sensitive text:
   * - build it in a named secure_string with append() or +=, not with
   *   operator+ or substr();
   * - construct a secure_string from an iterator range rather than passing
   *   the range to append(), assign(), insert() or replace();
   * - call swap() on the secure_string, not on the result of a mutator;
   * - do not slice it, or destroy it through a pointer to the base class.
   */
  class secure_string
    : public std::
          basic_string<char, std::char_traits<char>, secure_allocator<char>> {
  public:
    using base_type =
        std::basic_string<char, std::char_traits<char>, secure_allocator<char>>;

    using base_type::base_type;
    secure_string() noexcept = default;
    // Hides the inherited iterator constructor, so that the characters read
    // are wiped if reading the range throws. Takes the same iterators.
    template<typename InputIt>
        requires std::input_iterator<InputIt> ||
        std::is_convertible_v<
            typename std::iterator_traits<InputIt>::iterator_category,
            std::input_iterator_tag>
        secure_string(
            InputIt first, InputIt last, const allocator_type & /*alloc*/ = {}
        )
      : secure_string() {
      if constexpr (
          std::contiguous_iterator<InputIt> &&
          std::is_same_v<std::iter_value_t<InputIt>, char>
      ) {
        append(std::to_address(first), static_cast<size_type>(last - first));
      } else {
        if constexpr (std::forward_iterator<InputIt>) {
          reserve(static_cast<size_type>(std::distance(first, last)));
        }
        // Not append(first, last): the standard library may copy the range
        // through a temporary string, which is not wiped.
        for (; first != last; ++first) {
          push_back(static_cast<char>(*first));
        }
      }
    }
    secure_string(const secure_string &) = default;
    secure_string(secure_string &&other) noexcept
      : base_type(std::move(static_cast<base_type &>(other))) {
      other.wipe();
    }
    secure_string(const base_type &other) : base_type(other) {}
    secure_string(base_type &&other) noexcept : base_type(std::move(other)) {
      wipe(other);
    }
    // These hide the inherited allocator-extended move, which does not wipe
    // the source. The secure_string&& overloads here and in assign() keep
    // libc++ from picking its string_view template, which copies.
    secure_string(base_type &&other, const allocator_type &alloc)
      : base_type(std::move(other), alloc) {
      wipe(other);
    }
    secure_string(secure_string &&other, const allocator_type &alloc)
      : secure_string(static_cast<base_type &&>(other), alloc) {}

    secure_string &operator=(const secure_string &) = default;
    secure_string &operator=(secure_string &&other) noexcept {
      return *this = static_cast<base_type &&>(other);
    }
    using base_type::operator=;
    secure_string &operator=(base_type &&other) noexcept {
      if (static_cast<base_type *>(this) != &other) {
        wipe();
        base_type::operator=(std::move(other));
        wipe(other);
      }
      return *this;
    }

    using base_type::assign;
    secure_string &assign(base_type &&other) noexcept {
      return *this = std::move(other);
    }
    secure_string &assign(secure_string &&other) noexcept {
      return *this = static_cast<base_type &&>(other);
    }

    // The inherited swap() may copy a short value through a temporary that
    // is not wiped; this one swaps through moves that wipe.
    void swap(base_type &other) noexcept {
      if (static_cast<base_type *>(this) != &other) {
        secure_string tmp(std::move(other));  // wipes other
        other = std::move(static_cast<base_type &>(*this));
        *this = std::move(tmp);  // wipes what the move left in *this
      }
    }
    friend void swap(secure_string &a, secure_string &b) noexcept { a.swap(b); }
    friend void swap(secure_string &a, base_type &b) noexcept { a.swap(b); }
    friend void swap(base_type &a, secure_string &b) noexcept { b.swap(a); }

    ~secure_string() { wipe(); }

    /** @brief Empties the string and zeroes all of its storage. */
    void wipe() noexcept { wipe(*this); }

  private:
    // shrink_to_fit() frees the heap buffer of the empty string through
    // secure_allocator, which zeroes it; then the buffer in use is zeroed.
    // It does not allocate for an empty string in libstdc++, libc++ or
    // MSVC, so it does not throw here.
    // resize(capacity()) does not reallocate; it makes the whole buffer part
    // of [data(), data() + size()], the range data() may be written in.
    static void wipe(base_type &s) noexcept {
      s.clear();
      s.shrink_to_fit();
      s.resize(s.capacity());
      secure_clear(s.data(), s.size());
      s.clear();
    }
  };

  // ---- Heterogeneous comparisons ----
  //
  // secure_bytes / secure_string differ from the default-allocator containers
  // only in their allocator type (and secure_string in its wiping), but the
  // standard comparison operators are not heterogeneous across allocators.
  // These let callers and tests compare secure and plain containers
  // element-wise without copying secrets into a plain one.

  inline bool
      operator==(const secure_bytes &a, const std::vector<unsigned char> &b) {
    return std::equal(a.begin(), a.end(), b.begin(), b.end());
  }
  inline bool
      operator==(const std::vector<unsigned char> &a, const secure_bytes &b) {
    return b == a;
  }
  inline bool
      operator!=(const secure_bytes &a, const std::vector<unsigned char> &b) {
    return !(a == b);
  }
  inline bool
      operator!=(const std::vector<unsigned char> &a, const secure_bytes &b) {
    return !(b == a);
  }

  inline bool operator==(const secure_string &a, const std::string &b) {
    return std::equal(a.begin(), a.end(), b.begin(), b.end());
  }
  inline bool operator==(const std::string &a, const secure_string &b) {
    return b == a;
  }
  inline bool operator!=(const secure_string &a, const std::string &b) {
    return !(a == b);
  }
  inline bool operator!=(const std::string &a, const secure_string &b) {
    return !(b == a);
  }
  // Exact matches for string literals: otherwise the std::string overloads
  // above and std::basic_string's own (const char *) ones are ambiguous for
  // a secure_string.
  inline bool operator==(const secure_string &a, const char *b) {
    return std::string_view(a) == std::string_view(b);
  }
  inline bool operator==(const char *a, const secure_string &b) {
    return b == a;
  }
  inline bool operator!=(const secure_string &a, const char *b) {
    return !(a == b);
  }
  inline bool operator!=(const char *a, const secure_string &b) {
    return !(b == a);
  }

}  // namespace kmipcore

/** @brief Hashes a secure_string like the std::string_view of its value. */
template<> struct std::hash<kmipcore::secure_string> {
  std::size_t operator()(const kmipcore::secure_string &s) const noexcept {
    return std::hash<std::string_view>{}(s);
  }
};

#endif  // KMIPCORE_SECURE_MEMORY_HPP
