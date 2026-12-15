/*

test_imap_sync_parse.cpp
------------------------

Copyright (C) 2025, Sylvain Guinebert (github.com/sguinebert).

Distributed under the MIT license, see the accompanying file LICENSE or
copy at https://opensource.org/licenses/MIT.

*/


#define BOOST_TEST_MODULE imap_sync_parse_test

#include <boost/test/unit_test.hpp>
#include <mailxx/imap/sync_parse.hpp>

BOOST_AUTO_TEST_CASE(vanished_rfc_examples)
{
    auto plain = mailxx::imap::parse_vanished("* VANISHED 1:3,5,7:9");
    BOOST_REQUIRE(plain.has_value());
    BOOST_TEST(!plain->earlier);
    BOOST_REQUIRE(plain->ranges.size() == 3u);
    BOOST_TEST(plain->ranges[0].first == 1u);
    BOOST_TEST(plain->ranges[0].last == 3u);
    BOOST_TEST(plain->ranges[1].first == 5u);
    BOOST_TEST(plain->ranges[1].last == 5u);
    BOOST_TEST(plain->ranges[2].first == 7u);
    BOOST_TEST(plain->ranges[2].last == 9u);

    auto earlier = mailxx::imap::parse_vanished("* VANISHED (EARLIER) 1:3,5");
    BOOST_REQUIRE(earlier.has_value());
    BOOST_TEST(earlier->earlier);
    BOOST_REQUIRE(earlier->ranges.size() == 2u);
    BOOST_TEST(earlier->ranges[0].first == 1u);
    BOOST_TEST(earlier->ranges[0].last == 3u);
    BOOST_TEST(earlier->ranges[1].first == 5u);
    BOOST_TEST(earlier->ranges[1].last == 5u);
}

BOOST_AUTO_TEST_CASE(vanished_single_uid)
{
    auto one = mailxx::imap::parse_vanished("* VANISHED 5");
    BOOST_REQUIRE(one.has_value());
    BOOST_TEST(!one->earlier);
    BOOST_REQUIRE(one->ranges.size() == 1u);
    BOOST_TEST(one->ranges[0].first == 5u);
    BOOST_TEST(one->ranges[0].last == 5u);

    auto same = mailxx::imap::parse_vanished("* vanished 5:5");
    BOOST_REQUIRE(same.has_value());
    BOOST_TEST(same->ranges.size() == 1u);
    BOOST_TEST(same->ranges[0].first == 5u);
    BOOST_TEST(same->ranges[0].last == 5u);
}

BOOST_AUTO_TEST_CASE(vanished_earlier)
{
    auto parsed = mailxx::imap::parse_vanished("* VaNiShEd (EaRlIeR) 8:10");
    BOOST_REQUIRE(parsed.has_value());
    BOOST_TEST(parsed->earlier);
    BOOST_REQUIRE(parsed->ranges.size() == 1u);
    BOOST_TEST(parsed->ranges[0].first == 8u);
    BOOST_TEST(parsed->ranges[0].last == 10u);

    auto bare = mailxx::imap::parse_vanished("* VANISHED");
    BOOST_REQUIRE(bare.has_value());
    BOOST_TEST(!bare->earlier);
    BOOST_TEST(bare->ranges.empty());

    BOOST_TEST(!mailxx::imap::parse_vanished("* VANISHED (EARLIER)").has_value());
    BOOST_TEST(!mailxx::imap::parse_vanished("* VANISHED 1,").has_value());
    BOOST_TEST(!mailxx::imap::parse_vanished("* VANISHED abc").has_value());
}

BOOST_AUTO_TEST_CASE(vanished_inverted_range)
{
    BOOST_TEST(!mailxx::imap::parse_vanished("* VANISHED 3:1").has_value());
    BOOST_TEST(!mailxx::imap::parse_vanished("* VANISHED 1,3:1,5").has_value());
}

BOOST_AUTO_TEST_CASE(vanished_search_line)
{
    BOOST_TEST(!mailxx::imap::parse_vanished("* SEARCH 1 2 42").has_value());
    BOOST_TEST(!mailxx::imap::parse_vanished("* SEARCH").has_value());
}
