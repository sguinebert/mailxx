#define BOOST_TEST_MODULE smtp_submission_test

#include "smtp_peer.hpp"

namespace
{
template<typename Server, typename Client>
void exchange(Server server, Client run)
{
    asio::io_context ctx;
    tcp::acceptor listener(ctx, {asio::ip::address_v4::loopback(), 0});
    const auto port = listener.local_endpoint().port();
    auto script = std::async(std::launch::async, [&] { server(listener); });
    auto task = asio::co_spawn(ctx, [&]() -> asio::awaitable<void> {
        smtp::options opts;
        opts.timeout = 3s;
        opts.require_loopback = true;
        smtp::client client(ctx, opts);
        BOOST_REQUIRE(co_await client.connect("127.0.0.1", port));
        BOOST_REQUIRE(co_await client.read_greeting());
        BOOST_REQUIRE(co_await client.ehlo("localhost"));
        mailxx::message msg;
        msg.from({"Sender", "from@example.test"});
        msg.add_recipient({"First", "a@example.test"});
        msg.subject("Receipt");
        msg.content("Local test");
        co_await run(client, msg);
    }, asio::use_future);
    ctx.run();
    task.get();
    script.get();
}
} // namespace

BOOST_AUTO_TEST_CASE(missing_attachment_fails_before_mail_and_keeps_session)
{
    exchange([](tcp::acceptor& listener) {
        peer server(listener);
        server.expect("NOOP", "250 OK\r\n");
    }, [](smtp::client& client, mailxx::message& msg) -> asio::awaitable<void> {
        BOOST_REQUIRE(msg.attach_file("mailxx-missing-directory/missing.pdf", mailxx::string_t("missing.pdf"),
            mailxx::message::content_type_t(mailxx::message::media_type_t::APPLICATION, "pdf")));
        auto report = co_await client.submit(msg);
        BOOST_CHECK(report.state == smtp::submission_state::not_submitted);
        BOOST_REQUIRE(report.error);
#if defined(MAILXX_HAS_ASIO_FILE)
        BOOST_CHECK(report.error->code == mailxx::errc::file_io_failed);
#else
        BOOST_CHECK(report.error->code == mailxx::errc::file_io_unavailable);
#endif
        BOOST_CHECK(co_await client.noop());
    });
}

BOOST_AUTO_TEST_CASE(interrupting_a_progress_callback_discards_the_connection)
{
    exchange([](tcp::acceptor& listener) {
        peer server(listener);
        server.accept_envelope();
        server.expect("DATA", "354 start\r\n");
        asio::error_code ec;
        asio::read_until(server.socket, server.pending, "\r\n.\r\n", ec);
        BOOST_CHECK(ec);
    }, [](smtp::client& client, mailxx::message& msg) -> asio::awaitable<void> {
        smtp::submission_options opts;
        opts.progress = [](const auto&) { throw std::runtime_error("stop"); };
        bool stopped = false;
        try { (void)co_await client.submit(msg, {}, opts); }
        catch (const std::runtime_error&) { stopped = true; }
        BOOST_CHECK(stopped);
        auto noop = co_await client.noop();
        BOOST_REQUIRE(!noop);
        BOOST_CHECK(noop.error().code == mailxx::errc::smtp_invalid_state);
    });
}

BOOST_AUTO_TEST_CASE(missing_final_reply_never_retries)
{
    exchange([](tcp::acceptor& listener) {
        peer server(listener);
        server.accept_envelope();
        BOOST_CHECK(server.receive_data().find("Local test") != std::string::npos);
    }, [](smtp::client& client, mailxx::message& msg) -> asio::awaitable<void> {
        int retries = 0;
        auto policy = smtp::reconnection_policy::simple(1, 1ms);
        policy.on_reconnect_attempt = [&](auto, auto) { ++retries; return false; };
        client.set_reconnection_policy(policy);
        auto sent = co_await client.send_with_reconnection(msg, {});
        BOOST_REQUIRE(!sent);
        BOOST_CHECK(sent.error().code == mailxx::errc::smtp_submission_unknown);
        BOOST_CHECK_EQUAL(retries, 0);
    });
}

BOOST_AUTO_TEST_CASE(disconnect_before_data_is_retried)
{
    exchange([](tcp::acceptor& listener) {
        {
            peer first(listener);
            BOOST_CHECK(first.read_line().starts_with("MAIL FROM:"));
        }
        peer second(listener);
        second.accept_envelope();
        second.receive_data();
        second.respond("250 OK\r\n");
    }, [](smtp::client& client, mailxx::message& msg) -> asio::awaitable<void> {
        client.set_reconnection_policy(smtp::reconnection_policy::simple(1, 1ms));
        auto sent = co_await client.submit_with_reconnection(msg, {});
        BOOST_REQUIRE(sent);
        BOOST_CHECK(sent.state == smtp::submission_state::accepted);
        BOOST_CHECK_EQUAL(sent.server.status, 250);
        BOOST_CHECK_EQUAL(sent.recipients.size(), 1u);
    });
}

BOOST_AUTO_TEST_CASE(pipeline_drains_replies_and_reports_partial_acceptance)
{
    exchange([](tcp::acceptor& listener) {
        peer server(listener, "250-localhost\r\n250 PIPELINING\r\n");
        for (int i = 0; i < 2; ++i)
        {
            BOOST_CHECK(server.read_line().starts_with("MAIL FROM:"));
            BOOST_CHECK(server.read_line().find("a@example.test") != std::string::npos);
            BOOST_CHECK(server.read_line().find("b@example.test") != std::string::npos);
            if (i == 0)
                server.respond("550 Sender denied\r\n503 No sender\r\n503 No sender\r\n");
            else
                server.respond("250 OK\r\n250 OK\r\n550 Recipient denied\r\n");
        }
        server.receive_data();
        server.respond("250 2.0.0 Ok: queued as A1B2\r\n");
    }, [](smtp::client& client, mailxx::message& msg) -> asio::awaitable<void> {
        msg.add_recipient({"Second", "b@example.test"});
        smtp::submission_options opts;
        opts.pipelining = true;
        opts.allow_partial = true;
        auto rejected = co_await client.submit(msg, {}, opts);
        BOOST_CHECK(rejected.state == smtp::submission_state::rejected);
        BOOST_CHECK_EQUAL(rejected.server.status, 550);
        BOOST_CHECK(rejected.error && rejected.error->code == mailxx::errc::smtp_mail_from_rejected);
        auto accepted = co_await client.submit(msg, {}, opts);
        BOOST_REQUIRE(accepted);
        BOOST_CHECK_EQUAL(accepted.queue_id, "A1B2");
        BOOST_REQUIRE_EQUAL(accepted.recipients.size(), 2u);
        BOOST_CHECK(accepted.recipients[0].accepted());
        BOOST_CHECK_EQUAL(accepted.recipients[1].address, "b@example.test");
        BOOST_CHECK_EQUAL(accepted.recipients[1].server.status, 550);
    });
}

BOOST_AUTO_TEST_CASE(frozen_chunking_preserves_bytes_and_accepts_generic_reply)
{
    const std::string raw = "Subject: x\r\n\r\n." + std::string(9000, 'a') + "\r\n";
    exchange([&](tcp::acceptor& listener) {
        peer server(listener, "250-localhost\r\n250 CHUNKING\r\n");
        server.accept_envelope();
        std::string received;
        for (;;)
        {
            const auto cmd = server.read_line();
            BOOST_REQUIRE(cmd.starts_with("BDAT "));
            const auto size = std::stoul(cmd.substr(5));
            if (server.pending.size() < size)
                asio::read(server.socket, server.pending, asio::transfer_exactly(size - server.pending.size()));
            std::string part(size, '\0');
            std::istream(&server.pending).read(part.data(), size);
            received += part;
            server.respond("250 OK\r\n");
            if (cmd.ends_with(" LAST"))
                break;
        }
        BOOST_CHECK_EQUAL(received, raw);
    }, [&](smtp::client& client, mailxx::message&) -> asio::awaitable<void> {
        smtp::envelope env{"from@example.test", {"a@example.test"}};
        auto sent = co_await client.send_frozen(std::as_bytes(std::span(raw)), raw.size(), env);
        BOOST_CHECK(sent);
        BOOST_CHECK(sent.queue_id.empty());
    });
}
