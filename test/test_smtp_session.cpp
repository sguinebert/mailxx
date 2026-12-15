#define BOOST_TEST_MODULE smtp_session_test

#include "smtp_peer.hpp"
#include <mailxx/mime/message_builder.hpp>
#include <mailxx/smtp/session.hpp>

BOOST_AUTO_TEST_CASE(session_reuses_one_connection_and_keeps_bcc_private)
{
    asio::io_context ctx;
    tcp::acceptor listener(ctx, {asio::ip::address_v4::loopback(), 0});
    const auto port = listener.local_endpoint().port();
    auto script = std::async(std::launch::async, [&] {
        peer server(listener);
        for (int i = 0; i < 2; ++i)
        {
            server.accept_envelope();
            auto hidden = server.read_line();
            BOOST_CHECK(hidden.find("hidden@example.test") != hidden.npos);
            server.respond("250 OK\r\n");
            auto data = server.receive_data();
            BOOST_CHECK(data.find("hidden@example.test") == data.npos);
            BOOST_CHECK(data.find("multipart/alternative") != data.npos);
            BOOST_CHECK(data.find("text/plain") < data.find("text/html"));
            server.respond("250 accepted\r\n");
        }
        server.expect("QUIT", "221 bye\r\n");
    });
    auto task = asio::co_spawn(ctx, [&]() -> asio::awaitable<void> {
        smtp::session session(ctx, {.host = "127.0.0.1", .port = port, .security = mailxx::net::tls_mode::none});
        auto msg = mailxx::message_builder().from("Alice", "a@example.test").to("b@example.test")
            .bcc("hidden@example.test").subject("Hi").text("Hello").html("<p>Hello</p>").build();
        BOOST_REQUIRE(msg);
        for (int i = 0; i < 2; ++i)
        {
            auto sent = co_await session.send(*msg);
            BOOST_REQUIRE(sent);
            BOOST_CHECK_EQUAL(sent.recipients.size(), 2u);
        }
        BOOST_CHECK(co_await session.quit());
        BOOST_CHECK(co_await session.quit());
    }, asio::use_future);
    ctx.run();
    task.get();
    script.get();
}

BOOST_AUTO_TEST_CASE(cleartext_credentials_are_refused_before_connect)
{
    asio::io_context ctx;
    auto task = asio::co_spawn(ctx, [&]() -> asio::awaitable<void> {
        smtp::session session(ctx, {.host = "127.0.0.1", .security = mailxx::net::tls_mode::none,
            .username = "user", .password = "local-test"});
        mailxx::message msg;
        auto report = co_await session.send(msg);
        BOOST_REQUIRE(report.error);
        BOOST_CHECK(report.error->code == mailxx::errc::smtp_invalid_state);
        BOOST_CHECK(report.state == smtp::submission_state::not_submitted);
    }, asio::use_future);
    ctx.run();
    task.get();
}
