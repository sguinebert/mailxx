/*

pool/connection_pool.hpp
------------------------

Copyright (C) 2025, Sylvain Guinebert (github.com/sguinebert).

Distributed under the MIT license, see the accompanying file LICENSE or
copy at https://opensource.org/licenses/MIT.

*/

#pragma once

#include <algorithm>
#include <memory>
#include <vector>
#include <deque>
#include <functional>
#include <atomic>
#include <mutex>
#include <optional>
#include <variant>
#include <mailxx/detail/asio_decl.hpp>
#include <mailxx/detail/log.hpp>
#include <mailxx/detail/result.hpp>
#include <mailxx/pool/pool_config.hpp>

namespace mailxx::pool
{

using namespace mailxx::asio;


// Forward declaration
template<typename Client>
class connection_pool;


/**
 * RAII wrapper for a pooled connection.
 * Automatically returns the connection to the pool when destroyed.
 */
template<typename Client>
class pooled_connection
{
public:
    using pool_type = connection_pool<Client>;
    
    pooled_connection() = default;
    
    pooled_connection(pooled_connection&& other) noexcept
        : client_(std::move(other.client_))
        , metadata_(std::move(other.metadata_))
        , pool_(other.pool_)
        , valid_(other.valid_)
    {
        other.pool_.reset();
        other.valid_ = false;
    }
    
    pooled_connection& operator=(pooled_connection&& other) noexcept
    {
        if (this != &other)
        {
            release();
            client_ = std::move(other.client_);
            metadata_ = std::move(other.metadata_);
            pool_ = other.pool_;
            valid_ = other.valid_;
            other.pool_.reset();
            other.valid_ = false;
        }
        return *this;
    }
    
    // Non-copyable
    pooled_connection(const pooled_connection&) = delete;
    pooled_connection& operator=(const pooled_connection&) = delete;
    
    ~pooled_connection()
    {
        release();
    }
    
    /// Access the underlying client
    Client& operator*() { return *client_; }
    const Client& operator*() const { return *client_; }
    
    Client* operator->() { return client_.get(); }
    const Client* operator->() const { return client_.get(); }
    
    Client* get() { return client_.get(); }
    const Client* get() const { return client_.get(); }
    
    /// Check if connection is valid
    explicit operator bool() const noexcept { return valid_ && client_ != nullptr; }
    
    /// Mark connection as invalid (won't be returned to pool)
    void invalidate() noexcept { valid_ = false; }
    
    /// Get connection metadata
    const connection_metadata& metadata() const { return metadata_; }
    
    /// Explicitly release back to pool (normally done by destructor)
    void release()
    {
        if (client_)
        {
            client_->clear_secrets();
            metadata_.mark_used();
            if (auto pool = pool_.lock())
            {
                pool->return_connection(std::move(client_), std::move(metadata_), valid_);
            }
            client_.reset();
        }
        valid_ = false;
    }
    
private:
    friend class connection_pool<Client>;
    
    pooled_connection(std::unique_ptr<Client> client, connection_metadata meta, std::weak_ptr<pool_type> pool)
        : client_(std::move(client))
        , metadata_(std::move(meta))
        , pool_(pool)
        , valid_(true)
    {
    }
    
    std::unique_ptr<Client> client_;
    connection_metadata metadata_;
    std::weak_ptr<pool_type> pool_;
    bool valid_ = false;
};


/**
 * Generic connection pool with async support.
 * 
 * @tparam Client The client type (e.g., smtp::client, imap_client)
 */
template<typename Client>
class connection_pool : public std::enable_shared_from_this<connection_pool<Client>>
{
public:
    using client_type = Client;
    using pooled_type = pooled_connection<Client>;
    using factory_type = std::function<awaitable<mailxx::result<std::unique_ptr<Client>>>()>;
    using validator_type = std::function<awaitable<mailxx::result<bool>>(Client&)>;
    
    /**
     * Create a connection pool.
     * 
     * @param executor The executor for async operations
     * @param config Pool configuration
     * @param factory Function that creates new connections
     */
    connection_pool(any_io_executor executor, pool_config config, factory_type factory)
        : executor_(std::move(executor))
        , config_(std::move(config))
        , factory_(std::move(factory))
        , channel_(executor_, std::max<std::size_t>(1, config_.max_connections))
        , shutdown_(false)
    {
        if (!factory_)
        {
            init_error_ = make_error(errc::pool_config_error, "Pool factory function is required.");
            shutdown_.store(true, std::memory_order_release);
        }
    }
    
    ~connection_pool()
    {
        // Note: Should call drain() before destruction in async context
        shutdown_.store(true, std::memory_order_release);
    }
    
    // Non-copyable, non-movable
    connection_pool(const connection_pool&) = delete;
    connection_pool& operator=(const connection_pool&) = delete;
    connection_pool(connection_pool&&) = delete;
    connection_pool& operator=(connection_pool&&) = delete;
    
    /**
     * Set a custom validator function.
     * Called before returning a connection if validate_on_acquire is true.
     */
    void set_validator(validator_type validator)
    {
        std::lock_guard lock(pool_mutex_);
        validator_ = std::move(validator);
    }
    
    /**
     * Pre-create minimum connections (warmup the pool).
     */
    awaitable<mailxx::result_void> warmup()
    {
        MAILXX_LOG_INFO("POOL", "Warming up pool with " << config_.min_connections << " connections");

        auto ready = ensure_ready();
        if (!ready)
            co_return ready;

        auto self = this->shared_from_this();
        for (std::size_t i = 0; i < config_.min_connections; ++i)
        {
            auto created = co_await try_create(true);
            if (!created)
                co_return mailxx::fail_void(std::move(created).error());
            if (!*created)
                break;
            return_connection(std::move(*created), {}, true);
        }
        co_return mailxx::ok();
    }
    
    /**
     * Acquire a connection from the pool.
     * Creates a new connection if pool is empty and under max limit.
     * Waits if pool is at max capacity.
     * 
     * @return Result containing a pooled connection or an error
     */
    awaitable<mailxx::result<pooled_type>> acquire()
    {
        auto ready = ensure_ready();
        if (!ready)
            co_return mailxx::fail<pooled_type>(std::move(ready).error());
        
        auto start_time = std::chrono::steady_clock::now();
        
        auto self = this->shared_from_this();
        {
            std::lock_guard lock(pool_mutex_);
            ++stats_.acquisitions_total;
            if (config_.max_pending_requests && stats_.pending_requests >= config_.max_pending_requests)
                co_return mailxx::fail<pooled_type>(errc::pool_exhausted, "Connection pool exhausted");
            ++stats_.pending_requests;
        }
        struct request_guard
        {
            connection_pool& owner;
            ~request_guard()
            {
                std::lock_guard lock(owner.pool_mutex_);
                --owner.stats_.pending_requests;
            }
        } request{*this};

        auto result = co_await acquire_impl();
        {
            std::lock_guard lock(pool_mutex_);
            if (result)
            {
                auto wait_time = std::chrono::steady_clock::now() - start_time;
                if (wait_time > std::chrono::milliseconds{1})
                {
                    ++stats_.acquisitions_waited;
                    // Update rolling average
                    auto wait_us = std::chrono::duration_cast<std::chrono::microseconds>(wait_time);
                    stats_.avg_wait_time = std::chrono::microseconds{
                        (stats_.avg_wait_time.count() * (stats_.acquisitions_waited - 1) + wait_us.count())
                        / stats_.acquisitions_waited
                    };
                }
                else
                {
                    ++stats_.acquisitions_immediate;
                }
            }
        }

        if (!result)
            co_return mailxx::fail<pooled_type>(std::move(result).error());
        co_return std::move(*result);
    }
    
    /**
     * Drain all connections and prevent new acquisitions.
     * Waits for all in-use connections to be returned.
     */
    awaitable<mailxx::result_void> drain()
    {
        MAILXX_LOG_INFO("POOL", "Draining pool...");
        shutdown_.store(true, std::memory_order_release);
        
        // Close the channel to wake up any waiters
        channel_.close();
        
        // Wait for all in-use connections to return
        while (true)
        {
            {
                std::lock_guard lock(pool_mutex_);
                if (stats_.in_use_connections == 0 && creating_ == 0 && stats_.pending_requests == 0)
                    break;
            }
            
            // Yield and check again
            steady_timer timer(executor_);
            timer.expires_after(std::chrono::milliseconds{100});
            auto [ec] = co_await timer.async_wait(use_nothrow_awaitable);
            if (ec)
                co_return mailxx::fail_void(errc::net_io_failed, "Pool drain wait failed", ec.message(), ec);
        }
        
        std::deque<pooled_entry> closed;
        {
            std::lock_guard lock(pool_mutex_);
            closed.swap(idle_connections_);
            stats_.connections_closed += closed.size();
            stats_.total_connections -= closed.size();
            stats_.idle_connections = 0;
        }
        
        MAILXX_LOG_INFO("POOL", "Pool drained");
        co_return mailxx::ok();
    }
    
    /**
     * Get current pool statistics.
     */
    pool_stats stats() const
    {
        std::lock_guard lock(pool_mutex_);
        return stats_;
    }
    
    /**
     * Get number of available (idle) connections.
     */
    std::size_t available() const
    {
        std::lock_guard lock(pool_mutex_);
        return idle_connections_.size();
    }
    
    /**
     * Get number of connections currently in use.
     */
    std::size_t in_use() const
    {
        std::lock_guard lock(pool_mutex_);
        return stats_.in_use_connections;
    }
    
    /**
     * Get total number of connections (idle + in_use).
     */
    std::size_t size() const
    {
        std::lock_guard lock(pool_mutex_);
        return stats_.total_connections;
    }
    
    /**
     * Get the pool configuration.
     */
    pool_config config() const
    {
        std::lock_guard lock(pool_mutex_);
        return config_;
    }
    
    /**
     * Resize the pool (change max_connections).
     */
    void resize(std::size_t new_max)
    {
        std::deque<pooled_entry> closed;
        std::size_t wake = 0;
        {
            std::lock_guard lock(pool_mutex_);
            if (new_max > config_.max_connections)
                wake = std::min(new_max - config_.max_connections, stats_.pending_requests);
            config_.max_connections = new_max;
            while (!idle_connections_.empty() && stats_.total_connections > new_max)
            {
                closed.push_back(std::move(idle_connections_.back()));
                idle_connections_.pop_back();
                --stats_.idle_connections;
                --stats_.total_connections;
                ++stats_.connections_closed;
            }
        }
        for (std::size_t i = 0; i < wake; ++i)
            notify_waiter();
    }

private:
    friend class pooled_connection<Client>;
    
    struct pooled_entry
    {
        std::unique_ptr<Client> client;
        connection_metadata metadata;
    };
    
    mailxx::result_void ensure_ready() const
    {
        if (init_error_)
            return mailxx::fail_void(*init_error_);
        if (shutdown_.load(std::memory_order_acquire))
            return mailxx::fail_void(errc::pool_invalid_state, "Pool is shutting down");
        return mailxx::ok();
    }

    awaitable<mailxx::result<pooled_type>> acquire_impl()
    {
        auto self = this->shared_from_this();
        const auto deadline = std::chrono::steady_clock::now() + config_.acquire_timeout;
        while (true)
        {
            std::unique_ptr<Client> client;
            connection_metadata metadata;
            validator_type validate;
            {
                std::lock_guard lock(pool_mutex_);
                if (shutdown_.load())
                    co_return mailxx::fail<pooled_type>(errc::pool_invalid_state, "Pool is shutting down");
                if (!idle_connections_.empty())
                {
                    if (config_.validate_on_acquire)
                        validate = validator_;
                    auto entry = std::move(idle_connections_.front());
                    idle_connections_.pop_front();
                    client = std::move(entry.client);
                    metadata = std::move(entry.metadata);
                    --stats_.idle_connections;
                    ++stats_.in_use_connections;
                }
            }

            if (client)
            {
                // A suspended validation still occupies a slot. The lease
                // releases it on failure, cancellation or an exception.
                pooled_type lease(std::move(client), metadata, self);
                if ((config_.max_lifetime.count() > 0 && metadata.age() >= config_.max_lifetime) ||
                    (config_.idle_timeout.count() > 0 && metadata.idle_time() >= config_.idle_timeout))
                {
                    lease.invalidate();
                    continue;
                }
                if (validate)
                {
                    lease.invalidate();
                    auto valid = co_await validate(*lease);
                    if (!valid || !*valid)
                        continue;
                    lease.valid_ = true;
                }
                if (shutdown_.load())
                    co_return mailxx::fail<pooled_type>(errc::pool_invalid_state, "Pool is shutting down");
                co_return mailxx::ok(std::move(lease));
            }

            auto created = co_await try_create(false);
            if (!created)
                co_return mailxx::fail<pooled_type>(std::move(created).error());
            if (*created)
                co_return mailxx::ok(pooled_type(std::move(*created), {}, self));

            // A stale notification must never restart the timeout.
            steady_timer timer(executor_, deadline);
            using namespace mailxx::asio::experimental::awaitable_operators;
            auto res = co_await (timer.async_wait(use_nothrow_awaitable) ||
                channel_.async_receive(use_nothrow_awaitable));
            if (shutdown_.load())
                co_return mailxx::fail<pooled_type>(errc::pool_invalid_state, "Pool is shutting down");
            if (res.index() == 0 && !std::get<0>(std::get<0>(res)))
            {
                std::lock_guard lock(pool_mutex_);
                ++stats_.acquisitions_timeout;
                co_return mailxx::fail<pooled_type>(errc::pool_timeout, "Connection pool acquire timeout");
            }
            if (res.index() != 1 || std::get<0>(std::get<1>(res)))
                co_return mailxx::fail<pooled_type>(errc::net_cancelled, "Connection pool acquire cancelled");
        }
    }

    // An empty success means all slots are occupied. Reserve before the
    // factory can suspend, including when a warmup races with acquire().
    awaitable<mailxx::result<std::unique_ptr<Client>>> try_create(bool warming)
    {
        {
            std::lock_guard lock(pool_mutex_);
            if (shutdown_.load())
                co_return mailxx::fail<std::unique_ptr<Client>>(errc::pool_invalid_state, "Pool is shutting down");
            const auto limit = warming ? std::min(config_.min_connections, config_.max_connections)
                                       : config_.max_connections;
            if (stats_.total_connections + creating_ >= limit)
                co_return mailxx::ok(std::unique_ptr<Client>{});
            ++creating_;
        }

        struct reservation
        {
            connection_pool& owner;
            bool pending = true;
            ~reservation()
            {
                if (!pending)
                    return;
                {
                    std::lock_guard lock(owner.pool_mutex_);
                    --owner.creating_;
                    ++owner.stats_.connections_failed;
                }
                owner.notify_waiter();
            }
        } slot{*this};

        auto created = co_await create_connection();
        if (!created)
            co_return created;
        if (!*created)
            co_return mailxx::fail<std::unique_ptr<Client>>(errc::pool_config_error, "Factory returned an empty connection.");
        {
            std::lock_guard lock(pool_mutex_);
            if (shutdown_.load())
                co_return mailxx::fail<std::unique_ptr<Client>>(errc::pool_invalid_state, "Pool is shutting down");
            if (stats_.total_connections >= config_.max_connections)
                co_return mailxx::ok(std::unique_ptr<Client>{});
            slot.pending = false;
            --creating_;
            ++stats_.total_connections;
            ++stats_.connections_created;
            ++stats_.in_use_connections;
        }
        co_return created;
    }

    awaitable<mailxx::result<std::unique_ptr<Client>>> create_connection()
    {
        unsigned int attempts = 0;
        std::optional<error_info> last_error;
        const unsigned int max_attempts = config_.creation_retry_count == 0 ? 1 : config_.creation_retry_count;
        
        while (attempts < max_attempts)
        {
            auto res = co_await factory_();
            if (res)
                co_return res;
            last_error = res.error();

            ++attempts;
            if (attempts < max_attempts)
            {
                MAILXX_LOG_DEBUG("POOL", "Connection creation failed, retry "
                    << attempts << "/" << max_attempts);

                steady_timer timer(executor_);
                timer.expires_after(config_.creation_retry_delay);
                auto [ec] = co_await timer.async_wait(use_nothrow_awaitable);
                if (ec)
                    co_return mailxx::fail<std::unique_ptr<Client>>(errc::net_io_failed,
                        "Pool connection retry wait failed", ec.message(), ec);
            }
        }

        if (last_error)
            co_return mailxx::fail<std::unique_ptr<Client>>(std::move(*last_error));
        co_return mailxx::fail<std::unique_ptr<Client>>(errc::pool_config_error, "Connection creation failed");
    }
    
    void notify_waiter()
    {
        (void)channel_.try_send(mailxx::asio::error_code{}, true);
    }

    void return_connection(std::unique_ptr<Client> client, connection_metadata metadata, bool valid)
    {
        {
            std::lock_guard lock(pool_mutex_);
            --stats_.in_use_connections;
            const bool expired = config_.max_lifetime.count() > 0 && metadata.age() >= config_.max_lifetime;
            if (shutdown_.load() || !valid || expired || stats_.total_connections > config_.max_connections)
            {
                --stats_.total_connections;
                if (expired)
                    ++stats_.connections_recycled;
                else
                    ++stats_.connections_closed;
            }
            else
            {
                idle_connections_.push_back({std::move(client), std::move(metadata)});
                ++stats_.idle_connections;
            }
        }
        // Both reusable connections and freed slots can satisfy a waiter.
        notify_waiter();
    }

    any_io_executor executor_;
    pool_config config_;
    factory_type factory_;
    validator_type validator_;
    
    // Channel for signaling (using Asio experimental channel)
    mailxx::asio::experimental::concurrent_channel<void(mailxx::asio::error_code, bool)> channel_;
    
    // Connection storage
    mutable std::mutex pool_mutex_;
    std::deque<pooled_entry> idle_connections_;
    
    // Statistics
    std::size_t creating_ = 0;
    pool_stats stats_;
    
    // Shutdown flag
    std::atomic<bool> shutdown_;
    std::optional<error_info> init_error_;
};


/**
 * Create a shared pool (recommended for most use cases).
 */
template<typename Client>
auto make_pool(
    any_io_executor executor,
    pool_config config,
    typename connection_pool<Client>::factory_type factory)
{
    return std::make_shared<connection_pool<Client>>(
        std::move(executor), std::move(config), std::move(factory));
}

} // namespace mailxx::pool
