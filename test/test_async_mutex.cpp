#define BOOST_TEST_MODULE async_mutex_test

#include <atomic>
#include <future>
#include <thread>
#include <vector>
#include <boost/test/unit_test.hpp>
#include <mailxx/detail/async_mutex.hpp>

namespace asio = mailxx::asio;

BOOST_AUTO_TEST_CASE(cancelling_a_waiter_preserves_the_next_permit)
{
    asio::io_context ctx;
    mailxx::detail::async_mutex mutex(ctx.get_executor());
    auto owner = asio::co_spawn(ctx, mutex.lock(), asio::use_future);
    ctx.run();
    auto held = owner.get();
    BOOST_REQUIRE(held);
    ctx.restart();
    asio::cancellation_signal cancel;
    auto waiter = asio::co_spawn(ctx, mutex.lock(),
        asio::bind_cancellation_slot(cancel.slot(), asio::use_future));
    auto next = asio::co_spawn(ctx, mutex.lock(), asio::use_future);
    ctx.poll();
    cancel.emit(asio::cancellation_type::terminal);
    ctx.poll();
    BOOST_REQUIRE(waiter.wait_for(std::chrono::seconds(0)) == std::future_status::ready);
    auto cancelled = waiter.get();
    BOOST_REQUIRE(!cancelled);
    BOOST_CHECK(cancelled.error().code == mailxx::errc::net_cancelled);
    BOOST_CHECK(next.wait_for(std::chrono::seconds(0)) == std::future_status::timeout);
    *held = {};
    ctx.run_for(std::chrono::seconds(1));
    BOOST_REQUIRE(next.wait_for(std::chrono::seconds(0)) == std::future_status::ready);
    BOOST_CHECK(next.get());
}

BOOST_AUTO_TEST_CASE(concurrent_waiters_never_overlap_or_lose_the_permit)
{
    asio::io_context ctx;
    mailxx::detail::async_mutex mutex(ctx.get_executor());
    std::atomic<int> active{0};
    std::atomic<int> completed{0};
    std::atomic<bool> overlap{false};
    std::vector<std::future<void>> tasks;
    for (int i = 0; i < 16; ++i)
    {
        tasks.push_back(asio::co_spawn(ctx, [&]() -> asio::awaitable<void> {
            asio::steady_timer timer(co_await asio::this_coro::executor);
            for (int j = 0; j < 50; ++j)
            {
                auto guard = co_await mutex.lock();
                if (!guard)
                    co_return;
                if (active.fetch_add(1) != 0)
                    overlap = true;
                timer.expires_after(std::chrono::milliseconds(0));
                co_await timer.async_wait(asio::use_awaitable);
                --active;
                ++completed;
            }
        }, asio::use_future));
    }
    {
        std::vector<std::jthread> workers;
        for (int i = 0; i < 4; ++i)
            workers.emplace_back([&] { ctx.run_for(std::chrono::seconds(10)); });
    }
    BOOST_REQUIRE_EQUAL(completed.load(), 800);
    BOOST_CHECK(!overlap.load());
    for (auto& task : tasks)
        task.get();
}
