#pragma once

#include <chrono>
#include <tuple>
#include <variant>
#include <mailxx/detail/asio_decl.hpp>

namespace mailxx::net
{

// One deadline covers all TCP endpoints. The losing operation is cancelled
// and joined by Asio before the caller can destroy the socket or the timer.
template<typename Socket, typename Endpoints>
asio::awaitable<asio::error_code> connect_with_timeout(Socket& socket, const Endpoints& endpoints,
    std::chrono::steady_clock::duration timeout)
{
    using namespace asio::operators;
    if (timeout <= std::chrono::steady_clock::duration::zero())
        co_return asio::error::make_error_code(asio::error::timed_out);
    asio::steady_timer timer(socket.get_executor(), timeout);
    auto first = co_await (asio::async_connect(socket, endpoints, asio::use_nothrow_awaitable) ||
                           timer.async_wait(asio::use_nothrow_awaitable));
    if (first.index() == 0)
        co_return std::get<0>(std::get<0>(first));
    if (auto ec = std::get<0>(std::get<1>(first)))
        co_return ec;
    co_return asio::error::make_error_code(asio::error::timed_out);
}

} // namespace mailxx::net
