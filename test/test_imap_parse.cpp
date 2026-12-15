/*

test_imap_parse.cpp
-------------------

Copyright (C) 2025, Sylvain Guinebert (github.com/sguinebert).

Distributed under the MIT license, see the accompanying file LICENSE or
copy at https://opensource.org/licenses/MIT.

*/


#define BOOST_TEST_MODULE imap_parse_test

#include <boost/test/unit_test.hpp>
#include <mailxx/imap/types.hpp>


BOOST_AUTO_TEST_CASE(imap_parse_exists_recent)
{
    mailxx::imap::mailbox_stat stat;
    mailxx::imap::parse_mailbox_stat("* 23 EXISTS", stat);
    mailxx::imap::parse_mailbox_stat("* 7 RECENT", stat);

    BOOST_TEST(stat.messages_no == 23u);
    BOOST_TEST(stat.recent == 7u);
}

BOOST_AUTO_TEST_CASE(imap_parse_ok_items)
{
    mailxx::imap::mailbox_stat stat;
    mailxx::imap::parse_mailbox_stat("* OK [UNSEEN 12] unseen", stat);
    mailxx::imap::parse_mailbox_stat("* OK [UIDNEXT 33] next", stat);
    mailxx::imap::parse_mailbox_stat("* OK [UIDVALIDITY 12345] valid", stat);

    BOOST_TEST(stat.unseen == 12u);
    BOOST_TEST(stat.uid_next == 33u);
    BOOST_TEST(stat.uid_validity == 12345u);
}

BOOST_AUTO_TEST_CASE(imap_parse_search_ids)
{
    auto ids = mailxx::imap::parse_search_ids("* SEARCH 1 2 42");
    BOOST_TEST(ids.size() == 3u);
    BOOST_TEST(ids[0] == 1u);
    BOOST_TEST(ids[1] == 2u);
    BOOST_TEST(ids[2] == 42u);

    auto empty = mailxx::imap::parse_search_ids("* SEARCH");
    BOOST_TEST(empty.empty());

    auto not_search = mailxx::imap::parse_search_ids("* OK [UIDVALIDITY 1]");
    BOOST_TEST(not_search.empty());
}

BOOST_AUTO_TEST_CASE(imap_parse_sort_ids)
{
    auto ids = mailxx::imap::parse_sort_ids("* SORT 2 3 6");
    BOOST_TEST(ids.size() == 3u);
    BOOST_TEST(ids[0] == 2u);
    BOOST_TEST(ids[2] == 6u);
    BOOST_TEST(mailxx::imap::parse_sort_ids("* SEARCH 2 3").empty());
}

BOOST_AUTO_TEST_CASE(imap_parse_quota)
{
    auto quota = mailxx::imap::parse_quota("* QUOTA \"\" (STORAGE 10 512 MESSAGE 3 100)");
    BOOST_REQUIRE(quota.has_value());
    BOOST_TEST(quota->root.empty());
    BOOST_TEST(quota->resources.size() == 2u);
    BOOST_TEST(quota->resources[0].name == "STORAGE");
    BOOST_TEST(quota->resources[0].usage == 10u);
    BOOST_TEST(quota->resources[0].limit == 512u);
    BOOST_TEST(quota->resources[1].name == "MESSAGE");
    BOOST_TEST(!mailxx::imap::parse_quota("* QUOTAROOT INBOX \"\"").has_value());
}

BOOST_AUTO_TEST_CASE(imap_parse_namespace)
{
    auto personal = mailxx::imap::parse_namespace("* NAMESPACE ((\"\" \"/\")) NIL NIL");
    BOOST_REQUIRE(personal.has_value());
    BOOST_TEST(personal->personal.size() == 1u);
    BOOST_TEST(personal->personal[0].prefix.empty());
    BOOST_REQUIRE(personal->personal[0].delimiter.has_value());
    BOOST_TEST(*personal->personal[0].delimiter == "/");
    BOOST_TEST(personal->other.empty());
    BOOST_TEST(personal->shared.empty());

    auto shared = mailxx::imap::parse_namespace("* NAMESPACE NIL NIL ((\"Shared/\" \"/\"))");
    BOOST_REQUIRE(shared.has_value());
    BOOST_TEST(shared->personal.empty());
    BOOST_TEST(shared->shared.size() == 1u);
    BOOST_TEST(shared->shared[0].prefix == "Shared/");

    auto nil_delim = mailxx::imap::parse_namespace("* NAMESPACE ((\"\" NIL)) NIL NIL");
    BOOST_REQUIRE(nil_delim.has_value());
    BOOST_TEST(!nil_delim->personal[0].delimiter.has_value());
}

BOOST_AUTO_TEST_CASE(imap_parse_thread_tree)
{
    auto id_of = [](const mailxx::imap::thread_node& node) {
        BOOST_REQUIRE(node.id.has_value());
        return *node.id;
    };

    auto threads = mailxx::imap::parse_thread("* THREAD (2)(3 6 (4 23)(44 7 96))");
    BOOST_REQUIRE(threads.has_value());
    BOOST_TEST(threads->size() == 2u);
    BOOST_TEST(id_of(threads->at(0)) == 2u);
    BOOST_TEST(threads->at(0).children.empty());

    const auto& second = threads->at(1);
    BOOST_TEST(id_of(second) == 3u);
    BOOST_REQUIRE(second.children.size() == 1u);
    const auto& six = second.children[0];
    BOOST_TEST(id_of(six) == 6u);
    BOOST_REQUIRE(six.children.size() == 2u);
    BOOST_TEST(id_of(six.children[0]) == 4u);
    BOOST_REQUIRE(six.children[0].children.size() == 1u);
    BOOST_TEST(id_of(six.children[0].children[0]) == 23u);
    BOOST_TEST(id_of(six.children[1]) == 44u);
    BOOST_REQUIRE(six.children[1].children.size() == 1u);
    BOOST_TEST(id_of(six.children[1].children[0]) == 7u);
    BOOST_REQUIRE(six.children[1].children[0].children.size() == 1u);
    BOOST_TEST(id_of(six.children[1].children[0].children[0]) == 96u);

    auto siblings = mailxx::imap::parse_thread("* THREAD ((3)(5))");
    BOOST_REQUIRE(siblings.has_value());
    BOOST_REQUIRE(siblings->size() == 1u);
    BOOST_TEST(!siblings->front().id.has_value());
    BOOST_TEST(siblings->front().children.size() == 2u);
    BOOST_TEST(id_of(siblings->front().children[0]) == 3u);
    BOOST_TEST(id_of(siblings->front().children[1]) == 5u);

    BOOST_TEST(!mailxx::imap::parse_thread("* THREAD (").has_value());
    auto none = mailxx::imap::parse_thread("* THREAD");
    BOOST_REQUIRE(none.has_value());
    BOOST_TEST(none->empty());
}
