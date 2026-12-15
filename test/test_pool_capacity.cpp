#define BOOST_TEST_MODULE pool_capacity_test

#include <atomic>
#include <future>
#include <thread>
#include <boost/test/unit_test.hpp>
#include <mailxx/pool/connection_pool.hpp>

namespace asio = mailxx::asio;
namespace pool = mailxx::pool;
using namespace std::chrono_literals;

namespace
{
struct connection
{
    void clear_secrets() {}
};
using created = mailxx::result<std::unique_ptr<connection>>;
} // namespace

BOOST_AUTO_TEST_CASE(capacity_includes_connections_being_created)
{
    asio::io_context ctx;
    pool::pool_config config;
    config.min_connections = 0;
    config.max_connections = 2;
    config.acquire_timeout = 2s;
    std::atomic<int> created_count = 0;
    auto connections = pool::make_pool<connection>(ctx.get_executor(), config, [&]() -> asio::awaitable<created> {
        ++created_count;
        asio::steady_timer timer(ctx, 10ms);
        co_await timer.async_wait(asio::use_awaitable);
        co_return mailxx::ok(std::make_unique<connection>());
    });
    std::vector<std::future<bool>> requests;
    for (int i = 0; i < 12; ++i)
        requests.push_back(asio::co_spawn(ctx, [&]() -> asio::awaitable<bool> {
            auto lease = co_await connections->acquire();
            if (!lease)
                co_return false;
            asio::steady_timer timer(ctx, 1ms);
            co_await timer.async_wait(asio::use_awaitable);
            co_return true;
        }, asio::use_future));
    {
        std::vector<std::jthread> workers;
        for (int i = 0; i < 4; ++i)
            workers.emplace_back([&] { ctx.run(); });
    }
    for (auto& request : requests)
        BOOST_CHECK(request.get());
    BOOST_CHECK_EQUAL(created_count.load(), 2);
    BOOST_CHECK_EQUAL(connections->available(), 2u);
    BOOST_CHECK_EQUAL(connections->stats().pending_requests, 0u);
    ctx.restart();
    auto drain = asio::co_spawn(ctx, connections->drain(), asio::use_future);
    ctx.run();
    BOOST_CHECK(drain.get());
    BOOST_CHECK_EQUAL(connections->size(), 0u);
    BOOST_CHECK_EQUAL(connections->stats().idle_connections, 0u);
}

BOOST_AUTO_TEST_CASE(invalidation_wakes_a_waiter_and_repeated_warmup_is_bounded)
{
    asio::io_context ctx;
    pool::pool_config config;
    config.min_connections = 1;
    config.max_connections = 1;
    config.acquire_timeout = 500ms;
    auto connections = pool::make_pool<connection>(ctx.get_executor(), config, []() -> asio::awaitable<created> {
        co_return mailxx::ok(std::make_unique<connection>());
    });
    auto first = asio::co_spawn(ctx, connections->acquire(), asio::use_future);
    ctx.run();
    auto lease = first.get();
    BOOST_REQUIRE(lease);
    ctx.restart();
    auto waiting = asio::co_spawn(ctx, connections->acquire(), asio::use_future);
    ctx.poll();
    lease->invalidate();
    lease->release();
    ctx.run();
    auto replacement = waiting.get();
    BOOST_REQUIRE(replacement);
    replacement->release();
    ctx.restart();
    auto warm = asio::co_spawn(ctx, connections->warmup(), asio::use_future);
    ctx.run();
    BOOST_REQUIRE(warm.get());
    BOOST_CHECK_EQUAL(connections->size(), 1u);
    BOOST_CHECK_EQUAL(connections->available(), 1u);
}

BOOST_AUTO_TEST_CASE(failed_creation_releases_capacity_and_propagates_the_cause)
{
    asio::io_context ctx;
    pool::pool_config config;
    config.max_connections = 1;
    config.creation_retry_count = 1;
    int calls = 0;
    auto connections = pool::make_pool<connection>(ctx.get_executor(), config, [&]() -> asio::awaitable<created> {
        if (++calls == 1)
        {
            asio::steady_timer timer(ctx, 10ms);
            co_await timer.async_wait(asio::use_awaitable);
            co_return mailxx::fail<std::unique_ptr<connection>>(mailxx::errc::net_connect_failed, "Unavailable");
        }
        co_return mailxx::ok(std::make_unique<connection>());
    });
    auto failed = asio::co_spawn(ctx, connections->acquire(), asio::use_future);
    auto next = asio::co_spawn(ctx, connections->acquire(), asio::use_future);
    ctx.run();
    auto result = failed.get();
    BOOST_REQUIRE(!result);
    BOOST_CHECK(result.error().code == mailxx::errc::net_connect_failed);
    BOOST_CHECK(next.get());
    BOOST_CHECK_EQUAL(connections->stats().connections_failed, 1u);
    BOOST_CHECK_EQUAL(connections->stats().pending_requests, 0u);
}
