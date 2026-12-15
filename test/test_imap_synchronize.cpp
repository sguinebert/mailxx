#define BOOST_TEST_MODULE imap_synchronize_test

#include <future>
#include <boost/test/unit_test.hpp>
#include <mailxx/imap/client.hpp>

namespace asio = mailxx::asio;
namespace imap = mailxx::imap;
using tcp = asio::ip::tcp;

namespace
{
using script = std::vector<std::pair<std::string, std::string>>;

template<typename Scenario>
void synchronize_with(const script& exchanges, Scenario scenario)
{
    asio::io_context ctx;
    tcp::acceptor listener(ctx, {asio::ip::address_v4::loopback(), 0});
    const auto port = listener.local_endpoint().port();
    auto server = std::async(std::launch::async, [&] {
        auto socket = listener.accept();
        asio::write(socket, asio::buffer(std::string("* OK ready\r\n")));
        asio::streambuf buffer;
        for (const auto& [expected, lines] : exchanges)
        {
            asio::read_until(socket, buffer, "\r\n");
            std::string line;
            std::getline(std::istream(&buffer), line);
            line.pop_back();
            auto space = line.find(' ');
            BOOST_CHECK_EQUAL(line.substr(space + 1), expected);
            auto response = lines + line.substr(0, space) + " OK done\r\n";
            asio::write(socket, asio::buffer(response));
        }
    });
    auto task = asio::co_spawn(ctx, [&]() -> asio::awaitable<void> {
        imap::options opts;
        opts.max_search_results = 3;
        opts.timeout = std::chrono::seconds(3);
        imap::client client(ctx, opts);
        BOOST_REQUIRE(co_await client.connect("127.0.0.1", port));
        BOOST_REQUIRE(co_await client.read_greeting());
        co_await scenario(client);
    }, asio::use_future);
    ctx.run();
    task.get();
    server.get();
}
} // namespace

BOOST_AUTO_TEST_CASE(full_sync_accounts_for_flags_deletions_and_uid_reuse)
{
    synchronize_with({
        {"EXAMINE \"INBOX\"", "* 3 EXISTS\r\n* OK [UIDVALIDITY 42] valid\r\n"},
        {"UID FETCH 1:* (UID FLAGS)", "* 1 FETCH (UID 1 FLAGS ())\r\n* 2 FETCH (UID 2 FLAGS (\\Seen))\r\n"
            "* 3 FETCH (FLAGS (foo \\Flagged) UID 3)\r\n"},
        {"EXAMINE \"INBOX\"", "* 3 EXISTS\r\n* OK [UIDVALIDITY 42] valid\r\n"},
        {"UID FETCH 1:* (UID FLAGS)", "* 1 fetch (flags () uid 2)\r\n* 2 FETCH (UID 3 FLAGS (\\FLAGGED FOO))\r\n"
            "* 3 FETCH (UID 9 FLAGS (\\Seen))\r\n"},
        {"EXAMINE \"INBOX\"", "* 1 EXISTS\r\n* OK [UIDVALIDITY 43] valid\r\n"},
        {"UID FETCH 1:* (UID FLAGS)", "* 1 FETCH (UID 2 FLAGS (\\Seen))\r\n"},
        {"EXAMINE \"Archive\"", "* 0 EXISTS\r\n* OK [UIDVALIDITY 43] valid\r\n"}
    }, [](imap::client& client) -> asio::awaitable<void> {
        auto first = co_await client.synchronize("INBOX");
        BOOST_REQUIRE(first);
        BOOST_CHECK_EQUAL(first->added.size(), 3u);
        BOOST_CHECK(!first->reset);
        auto next = co_await client.synchronize("INBOX", first->checkpoint);
        BOOST_REQUIRE(next);
        BOOST_CHECK(next->added == std::vector<std::uint32_t>{9});
        BOOST_CHECK(next->removed == std::vector<std::uint32_t>{1});
        BOOST_CHECK(next->flags_changed == std::vector<std::uint32_t>{2});
        BOOST_CHECK(next->checkpoint.flags_by_uid.at(2).empty());
        auto reset = co_await client.synchronize("INBOX", next->checkpoint);
        BOOST_REQUIRE(reset);
        BOOST_CHECK(reset->reset);
        BOOST_CHECK(reset->added == std::vector<std::uint32_t>{2});
        BOOST_CHECK(reset->removed.empty());
        auto other = co_await client.synchronize("Archive", reset->checkpoint);
        BOOST_REQUIRE(other);
        BOOST_CHECK(other->reset);
        BOOST_CHECK(other->checkpoint.flags_by_uid.empty());
    });
}

BOOST_AUTO_TEST_CASE(qresync_applies_large_vanished_ranges_and_falls_back_on_count_mismatch)
{
    synchronize_with({
        {"CAPABILITY", "* CAPABILITY IMAP4rev1 ENABLE CONDSTORE QRESYNC\r\n"},
        {"ENABLE CONDSTORE", "* ENABLED CONDSTORE\r\n"},
        {"ENABLE QRESYNC", "* ENABLED QRESYNC\r\n"},
        {"EXAMINE \"INBOX\" (QRESYNC (42 50))", "* 2 EXISTS\r\n* OK [UIDVALIDITY 42] valid\r\n"
            "* OK [HIGHESTMODSEQ 55] seq\r\n* VANISHED (EARLIER) 2:4000000000\r\n"
            "* 1 FETCH (UID 1 MODSEQ (53) FLAGS (\\Seen))\r\n* 2 FETCH (UID 4000000001 FLAGS () MODSEQ (55))\r\n"},
        {"EXAMINE \"INBOX\" (QRESYNC (42 55))", "* 1 EXISTS\r\n* OK [UIDVALIDITY 42] valid\r\n"
            "* OK [HIGHESTMODSEQ 56] seq\r\n"},
        {"UID FETCH 1:* (UID FLAGS)", "* 1 FETCH (UID 1 FLAGS (\\Seen))\r\n"}
    }, [](imap::client& client) -> asio::awaitable<void> {
        BOOST_REQUIRE(co_await client.capability());
        BOOST_REQUIRE(co_await client.enable_qresync());
        imap::mailbox_checkpoint saved{"inbox", 42, 50, {{1, {}}, {2, {}}}};
        auto delta = co_await client.synchronize("INBOX", saved);
        BOOST_REQUIRE(delta);
        BOOST_CHECK(delta->incremental);
        BOOST_CHECK(delta->added == std::vector<std::uint32_t>{4000000001u});
        BOOST_CHECK(delta->removed == std::vector<std::uint32_t>{2});
        BOOST_CHECK(delta->flags_changed == std::vector<std::uint32_t>{1});
        auto next = co_await client.synchronize("INBOX", delta->checkpoint);
        BOOST_REQUIRE(next);
        BOOST_CHECK(!next->incremental);
        BOOST_CHECK(next->removed == std::vector<std::uint32_t>{4000000001u});
    });
}

BOOST_AUTO_TEST_CASE(incomplete_or_oversized_snapshot_does_not_replace_checkpoint)
{
    synchronize_with({
        {"EXAMINE \"INBOX\"", "* 1 EXISTS\r\n"},
        {"EXAMINE \"INBOX\"", "* 4 EXISTS\r\n* OK [UIDVALIDITY 42] valid\r\n"},
        {"EXAMINE \"INBOX\"", "* 1 EXISTS\r\n* OK [UIDVALIDITY 42] valid\r\n"},
        {"UID FETCH 1:* (UID FLAGS)", "* 1 FETCH (UID 1)\r\n"}
    }, [](imap::client& client) -> asio::awaitable<void> {
        imap::mailbox_checkpoint saved{"INBOX", 42, 30, {{1, {"\\SEEN"}}}};
        for (int i = 0; i < 3; ++i)
        {
            auto delta = co_await client.synchronize("INBOX", saved);
            BOOST_REQUIRE(!delta);
            BOOST_CHECK(delta.error().code == mailxx::errc::imap_parse_error);
        }
        BOOST_CHECK_EQUAL(saved.flags_by_uid.at(1).front(), "\\SEEN");
    });
}
