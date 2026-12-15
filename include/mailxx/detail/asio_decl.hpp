/*

asio_decl.hpp
-------------

Copyright (C) 2025, Sylvain Guinebert (github.com/sguinebert).

Distributed under the MIT license, see the accompanying file LICENSE or
copy at https://opensource.org/licenses/MIT.

Centralized Boost.Asio / standalone Asio declarations for mailxx.
This header simplifies async notation throughout the library.

*/

#pragma once

// Check for standalone Asio first
#if defined(MAILXX_USE_STANDALONE_ASIO)

#include <asio/version.hpp>
#if ASIO_VERSION < 102100 // Asio 1.21.0
#error "Asio version 1.21.0 or higher is required"
#endif

// Platform optimizations
#if defined(__linux__)
#define ASIO_HAS_IO_URING 1
#endif

#include <asio.hpp>
#include <asio/ssl.hpp>

#if defined(ASIO_HAS_CO_AWAIT)
#if __has_include(<asio/as_tuple.hpp>)
#include <asio/as_tuple.hpp>
#else
#include <asio/experimental/as_tuple.hpp>
#endif
#include <asio/experimental/awaitable_operators.hpp>
#include <asio/experimental/channel.hpp>
#include <asio/experimental/concurrent_channel.hpp>

namespace mailxx::asio
{
    // Core types
    using ::asio::awaitable;
    using ::asio::buffer;
    using ::asio::buffer_copy;
    using ::asio::buffer_size;
    using ::asio::const_buffer;
    using ::asio::mutable_buffer;
    using ::asio::co_spawn;
    using ::asio::bind_cancellation_slot;
    using ::asio::cancellation_signal;
    using ::asio::cancellation_type;
    using ::asio::detached;
    using ::asio::use_awaitable;
    using ::asio::io_context;
#if defined(ASIO_USE_TS_EXECUTOR_AS_DEFAULT)
    using any_io_executor = ::asio::io_context::executor_type;
#else
    using ::asio::any_io_executor;
#endif
    using ::asio::steady_timer;
    using ::asio::thread_pool;
#if defined(ASIO_HAS_FILE)
    using ::asio::random_access_file;
    using ::asio::stream_file;
#define MAILXX_HAS_ASIO_FILE 1
#endif
    using ::asio::streambuf;
    namespace experimental = ::asio::experimental;
    
    // IP networking
    namespace ip = ::asio::ip;
    using tcp = ::asio::ip::tcp;
    
    // Async operations
    using ::asio::async_write;
    using ::asio::async_read;
    using ::asio::async_read_until;
    using ::asio::async_compose;
    using ::asio::async_connect;
    using ::asio::dynamic_buffer;
    using ::asio::transfer_exactly;

    // Sync operations and tokens used in tests/helpers
    using ::asio::read;
    using ::asio::write;
    using ::asio::read_until;
    using ::asio::use_future;
    namespace this_coro = ::asio::this_coro;
    
    namespace ssl = ::asio::ssl;
    namespace error = ::asio::error;
    
    using executor_t = ::asio::io_context::executor_type;
    
    /// Non-throwing awaitable for use with std::expected
#if __has_include(<asio/as_tuple.hpp>)
    inline constexpr auto use_nothrow_awaitable = ::asio::as_tuple(::asio::use_awaitable);
#else
    inline constexpr auto use_nothrow_awaitable = ::asio::experimental::as_tuple(::asio::use_awaitable);
#endif
    
    namespace operators = ::asio::experimental::awaitable_operators;
    
    using error_code = ::asio::error_code;
    using system_error = ::asio::system_error;
    
} // namespace mailxx::asio

#else
#error "mailxx requires coroutine support (C++20) and Asio 1.21+"
#endif

#else // Use Boost.Asio (default)

#include <boost/asio/version.hpp>
#if BOOST_ASIO_VERSION < 102100 // Boost.Asio 1.21.0
#error "Boost.Asio version 1.21.0 or higher is required (Boost 1.78+)"
#endif

// Platform optimizations
#if defined(__linux__)
#define BOOST_ASIO_HAS_IO_URING 1
#endif

#include <boost/asio.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/ssl.hpp>

#if defined(BOOST_ASIO_HAS_CO_AWAIT)
#include <boost/asio/as_tuple.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/experimental/channel.hpp>
#include <boost/asio/experimental/concurrent_channel.hpp>
#include <boost/asio/redirect_error.hpp>

namespace mailxx::asio
{
    // Core types
    using boost::asio::awaitable;
    using boost::asio::buffer;
    using boost::asio::buffer_copy;
    using boost::asio::buffer_size;
    using boost::asio::const_buffer;
    using boost::asio::mutable_buffer;
    using boost::asio::co_spawn;
    using boost::asio::bind_cancellation_slot;
    using boost::asio::cancellation_signal;
    using boost::asio::cancellation_type;
    using boost::asio::detached;
    using boost::asio::use_awaitable;
    using boost::asio::io_context;
#if defined(BOOST_ASIO_USE_TS_EXECUTOR_AS_DEFAULT)
    using any_io_executor = boost::asio::io_context::executor_type;
#else
    using boost::asio::any_io_executor;
#endif
    using boost::asio::steady_timer;
    using boost::asio::thread_pool;
#if defined(BOOST_ASIO_HAS_FILE)
    using boost::asio::random_access_file;
    using boost::asio::stream_file;
#define MAILXX_HAS_ASIO_FILE 1
#endif
    using boost::asio::redirect_error;
    using boost::asio::streambuf;
    namespace experimental = boost::asio::experimental;
    
    // IP networking
    namespace ip = boost::asio::ip;
    using tcp = boost::asio::ip::tcp;
    
    // Async operations
    using boost::asio::async_write;
    using boost::asio::async_read;
    using boost::asio::async_read_until;
    using boost::asio::async_compose;
    using boost::asio::async_connect;
    using boost::asio::dynamic_buffer;
    using boost::asio::transfer_exactly;

    // Sync operations and tokens used in tests/helpers
    using boost::asio::read;
    using boost::asio::write;
    using boost::asio::read_until;
    using boost::asio::use_future;
    namespace this_coro = boost::asio::this_coro;
    
    namespace ssl = boost::asio::ssl;
    namespace error = boost::asio::error;
    
    using executor_t = boost::asio::io_context::executor_type;
    
    /// Non-throwing awaitable for use with std::expected
    inline constexpr auto use_nothrow_awaitable = boost::asio::as_tuple(boost::asio::use_awaitable);
    
    namespace operators = boost::asio::experimental::awaitable_operators;
    
    using error_code = boost::system::error_code;
    using system_error = boost::system::system_error;

} // namespace mailxx::asio

#else
#error "mailxx requires coroutine support (C++20) and Boost.Asio 1.21+ (Boost 1.78+)"
#endif

#endif // MAILXX_USE_STANDALONE_ASIO

#if defined(__linux__) && !defined(MAILXX_HAS_ASIO_FILE)
#error "mailxx on Linux requires Asio file support with io_uring enabled before including Asio"
#endif

namespace mailxx::asio
{
    template <typename T>
    decltype(auto) get_lowest_layer(T& stream) noexcept(noexcept(stream.lowest_layer()))
    {
        return stream.lowest_layer();
    }

    template <typename T>
    decltype(auto) get_lowest_layer(const T& stream) noexcept(noexcept(stream.lowest_layer()))
    {
        return stream.lowest_layer();
    }
} // namespace mailxx::asio

// Common chrono literals
namespace mailxx
{
    using namespace std::literals::chrono_literals;
    using std::chrono::steady_clock;
}
