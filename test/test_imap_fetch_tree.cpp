/*

test_imap_fetch_tree.cpp
------------------------

Copyright (C) 2026, Sylvain Guinebert (github.com/sguinebert).

Distributed under the MIT license, see the accompanying file LICENSE or
copy at https://opensource.org/licenses/MIT.

*/


#define BOOST_TEST_MODULE imap_fetch_tree_test

#include <boost/test/unit_test.hpp>
#include <mailxx/imap/fetch_tree.hpp>


BOOST_AUTO_TEST_CASE(imap_fetch_envelope_nil_sender)
{
    constexpr std::string_view fetch_line =
        R"env(* 12 FETCH (FLAGS (\Seen) ENVELOPE ("Wed, 17 Jul 1996 02:23:25 -0700 (PDT)" "Say \"hello\"" (("Terry Gray" NIL "gray" "cac.washington.edu")) NIL NIL ((NIL NIL "imap" "cac.washington.edu")) NIL NIL NIL "<B27397-0100000@cac.washington.edu>")))env";

    auto env = mailxx::imap::parse_envelope(fetch_line);
    BOOST_REQUIRE(env.has_value());
    BOOST_REQUIRE(env->date.has_value());
    BOOST_TEST(*env->date == "Wed, 17 Jul 1996 02:23:25 -0700 (PDT)");
    BOOST_REQUIRE(env->subject.has_value());
    BOOST_TEST(*env->subject == "Say \"hello\"");
    BOOST_REQUIRE(env->from.size() == 1u);
    BOOST_REQUIRE(env->from[0].name.has_value());
    BOOST_TEST(*env->from[0].name == "Terry Gray");
    BOOST_TEST(!env->from[0].adl.has_value());
    BOOST_REQUIRE(env->from[0].mailbox.has_value());
    BOOST_TEST(*env->from[0].mailbox == "gray");
    BOOST_REQUIRE(env->from[0].host.has_value());
    BOOST_TEST(*env->from[0].host == "cac.washington.edu");
    BOOST_TEST(env->sender.empty());
    BOOST_TEST(env->reply_to.empty());
    BOOST_REQUIRE(env->to.size() == 1u);
    BOOST_TEST(!env->to[0].name.has_value());
    BOOST_REQUIRE(env->to[0].mailbox.has_value());
    BOOST_TEST(*env->to[0].mailbox == "imap");
    BOOST_TEST(env->cc.empty());
    BOOST_TEST(env->bcc.empty());
    BOOST_TEST(!env->in_reply_to.has_value());
    BOOST_REQUIRE(env->message_id.has_value());
    BOOST_TEST(*env->message_id == "<B27397-0100000@cac.washington.edu>");

    auto bare = mailxx::imap::parse_envelope(
        R"env(("Wed, 17 Jul 1996 02:23:25 -0700 (PDT)" "minutes" (("Terry Gray" NIL "gray" "cac.washington.edu")) NIL NIL NIL NIL NIL NIL NIL))env");
    BOOST_REQUIRE(bare.has_value());
    BOOST_TEST(bare->from.size() == 1u);
    BOOST_TEST(bare->sender.empty());
    BOOST_TEST(*bare->from[0].mailbox == "gray");
}

BOOST_AUTO_TEST_CASE(imap_fetch_body_text_plain)
{
    auto body = mailxx::imap::parse_bodystructure(
        R"body(("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 3028 92))body");
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->media_type == "TEXT");
    BOOST_TEST(body->subtype == "PLAIN");
    BOOST_REQUIRE(body->parameters.size() == 1u);
    BOOST_TEST(body->parameters[0].first == "CHARSET");
    BOOST_TEST(body->parameters[0].second == "UTF-8");
    BOOST_TEST(!body->content_id.has_value());
    BOOST_TEST(!body->description.has_value());
    BOOST_TEST(body->transfer_encoding == "7BIT");
    BOOST_TEST(body->size == 3028u);
    BOOST_REQUIRE(body->line_count.has_value());
    BOOST_TEST(*body->line_count == 92u);
    BOOST_TEST(!body->disposition.has_value());
    BOOST_TEST(body->parts.empty());

    auto fetched = mailxx::imap::parse_bodystructure(
        R"body(* 1 FETCH (BODYSTRUCTURE ("TEXT" "PLAIN" NIL NIL NIL "QUOTED-PRINTABLE" 100 5 NIL ("ATTACHMENT" ("FILENAME" "a.txt")))))body");
    BOOST_REQUIRE(fetched.has_value());
    BOOST_TEST(fetched->size == 100u);
    BOOST_REQUIRE(fetched->line_count.has_value());
    BOOST_TEST(*fetched->line_count == 5u);
    BOOST_REQUIRE(fetched->disposition.has_value());
    BOOST_TEST(*fetched->disposition == "ATTACHMENT");
}

BOOST_AUTO_TEST_CASE(imap_fetch_body_multipart_mixed)
{
    auto body = mailxx::imap::parse_bodystructure(
        R"body((("TEXT" "PLAIN" ("CHARSET" "US-ASCII") NIL NIL "7BIT" 1152 23)("TEXT" "PLAIN" ("CHARSET" "US-ASCII" "NAME" "cc.diff") "<960723163407.20117h@cac.washington.edu>" "Compiler diff" "BASE64" 4554 73) "MIXED" ("BOUNDARY" "----=_foo") ("ATTACHMENT" NIL)))body");
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->media_type == "MULTIPART");
    BOOST_TEST(body->subtype == "MIXED");
    BOOST_REQUIRE(body->parts.size() == 2u);
    BOOST_TEST(body->parts[0].media_type == "TEXT");
    BOOST_TEST(body->parts[0].subtype == "PLAIN");
    BOOST_TEST(body->parts[0].size == 1152u);
    BOOST_REQUIRE(body->parts[0].line_count.has_value());
    BOOST_TEST(*body->parts[0].line_count == 23u);
    BOOST_TEST(body->parts[0].parameters.size() == 1u);
    BOOST_TEST(body->parts[1].subtype == "PLAIN");
    BOOST_TEST(body->parts[1].transfer_encoding == "BASE64");
    BOOST_TEST(body->parts[1].size == 4554u);
    BOOST_REQUIRE(body->parts[1].line_count.has_value());
    BOOST_TEST(*body->parts[1].line_count == 73u);
    BOOST_REQUIRE(body->parts[1].content_id.has_value());
    BOOST_TEST(*body->parts[1].content_id == "<960723163407.20117h@cac.washington.edu>");
    BOOST_REQUIRE(body->parts[1].description.has_value());
    BOOST_TEST(*body->parts[1].description == "Compiler diff");
    BOOST_REQUIRE(body->parts[1].parameters.size() == 2u);
    BOOST_TEST(body->parts[1].parameters[1].first == "NAME");
    BOOST_TEST(body->parts[1].parameters[1].second == "cc.diff");
    BOOST_REQUIRE(body->parameters.size() == 1u);
    BOOST_TEST(body->parameters[0].first == "BOUNDARY");
    BOOST_TEST(body->parameters[0].second == "----=_foo");
    BOOST_REQUIRE(body->disposition.has_value());
    BOOST_TEST(*body->disposition == "ATTACHMENT");
}

BOOST_AUTO_TEST_CASE(imap_fetch_truncated_returns_nullopt)
{
    BOOST_TEST(!mailxx::imap::parse_envelope(
        R"env(("Wed, 17 Jul 1996 02:23:25 -0700 (PDT)" "minutes" (("Terry Gray" NIL "gray"))env")
        .has_value());
    BOOST_TEST(!mailxx::imap::parse_envelope(R"env(* 1 FETCH (ENVELOPE ("only-date")))env").has_value());
    BOOST_TEST(!mailxx::imap::parse_bodystructure(
        R"body(("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 3028)body")
        .has_value());
    BOOST_TEST(!mailxx::imap::parse_bodystructure(
        R"body((("TEXT" "PLAIN" NIL NIL NIL "7BIT" 10 1) "MIXED")body")
        .has_value());
    BOOST_TEST(!mailxx::imap::parse_envelope(R"env(* 1 FETCH (ENVELOPE {12})env").has_value());
    const std::vector<std::string> subject{"Hello world"};
    auto with_literal = mailxx::imap::parse_envelope(
        R"env(* 1 FETCH (ENVELOPE (NIL {11} NIL NIL NIL NIL NIL NIL NIL NIL)))env",
        subject);
    BOOST_REQUIRE(with_literal.has_value());
    BOOST_REQUIRE(with_literal->subject.has_value());
    BOOST_TEST(*with_literal->subject == "Hello world");

    const std::vector<std::string> before{"DATE", "Hello world"};
    auto skipped = mailxx::imap::parse_envelope(
        R"env(* 1 FETCH (X {4} ENVELOPE (NIL {11} NIL NIL NIL NIL NIL NIL NIL NIL)))env",
        before);
    BOOST_REQUIRE(skipped.has_value());
    BOOST_REQUIRE(skipped->subject.has_value());
    BOOST_TEST(*skipped->subject == "Hello world");

    const std::vector<std::string> parts{"text", "plain", "utf-8", "8bit"};
    auto body = mailxx::imap::parse_bodystructure(
        R"body(* 1 FETCH (BODYSTRUCTURE ({4} {5} ("CHARSET" {5}) NIL NIL {4} 10)))body",
        parts);
    BOOST_REQUIRE(body.has_value());
    BOOST_TEST(body->media_type == "text");
    BOOST_TEST(body->subtype == "plain");
    BOOST_REQUIRE(body->parameters.size() == 1u);
    BOOST_TEST(body->parameters[0].second == "utf-8");
    BOOST_TEST(body->transfer_encoding == "8bit");
    BOOST_TEST(body->size == 10u);
    BOOST_TEST(!mailxx::imap::parse_bodystructure(R"body({8})body").has_value());
}
