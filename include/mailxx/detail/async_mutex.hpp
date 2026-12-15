/*

async_mutex.hpp
---------------

Copyright (C) 2025, Sylvain Guinebert (github.com/sguinebert).

Distributed under the MIT license, see the accompanying file LICENSE or
copy at https://opensource.org/licenses/MIT.

*/


#pragma once

#include <utility>

#include <mailxx/detail/asio_decl.hpp>
#include <mailxx/detail/result.hpp>

namespace mailxx::detail
{

class async_mutex
{
public:
    class scoped_lock
    {
    public:
        scoped_lock() noexcept = default;

        scoped_lock(const scoped_lock&) = delete;
        scoped_lock& operator=(const scoped_lock&) = delete;

        scoped_lock(scoped_lock&& other) noexcept
            : mutex_(std::exchange(other.mutex_, nullptr))
        {
        }

        scoped_lock& operator=(scoped_lock&& other) noexcept
        {
            if (this != &other)
            {
                unlock();
                mutex_ = std::exchange(other.mutex_, nullptr);
            }
            return *this;
        }

        ~scoped_lock()
        {
            unlock();
        }

    private:
        friend class async_mutex;

        explicit scoped_lock(async_mutex& mutex) noexcept
            : mutex_(&mutex)
        {
        }

        void unlock() noexcept
        {
            if (mutex_ != nullptr)
            {
                mutex_->unlock();
                mutex_ = nullptr;
            }
        }

        async_mutex* mutex_{nullptr};
    };

    explicit async_mutex(mailxx::asio::any_io_executor executor)
        : permits_(std::move(executor), 1)
    {
        unlock();
    }

    async_mutex(const async_mutex&) = delete;
    async_mutex& operator=(const async_mutex&) = delete;

    /// Lock the mutex asynchronously.
    /// @return Success with scoped_lock or error on cancellation/failure.
    mailxx::asio::awaitable<mailxx::result<scoped_lock>> lock()
    {
        // A buffered permit avoids a gap between observing a busy mutex and
        // registering a waiter. Asio also removes cancelled receives atomically.
        if (!permits_.try_receive([](mailxx::asio::error_code, bool) {}))
        {
            auto [ec, permit] = co_await permits_.async_receive(mailxx::asio::use_nothrow_awaitable);
            if (ec)
                co_return mailxx::fail<scoped_lock>(errc::net_cancelled, "async_mutex lock cancelled",
                    ec.message(), ec);
        }
        co_return mailxx::ok(scoped_lock(*this));
    }

private:
    void unlock() noexcept
    {
        (void)permits_.try_send(mailxx::asio::error_code{}, true);
    }

    mailxx::asio::experimental::concurrent_channel<void(mailxx::asio::error_code, bool)> permits_;
};

} // namespace mailxx::detail
