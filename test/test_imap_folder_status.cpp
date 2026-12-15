/*

test_imap_folder_status.cpp
---------------------------

Copyright (C) 2026, Sylvain Guinebert (github.com/sguinebert).

Distributed under the MIT license, see the accompanying file LICENSE or
copy at https://opensource.org/licenses/MIT.

*/


#define BOOST_TEST_MODULE imap_folder_status_test

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <initializer_list>
#include <string>
#include <vector>

#include <mailxx/imap/folder_status.hpp>


namespace
{

mailxx::imap::folder_role role_of(std::initializer_list<const char*> names)
{
    std::vector<std::string> attributes;
    attributes.reserve(names.size());
    for (const char* name : names)
        attributes.emplace_back(name);
    return mailxx::imap::role_from_attributes(attributes);
}

void expect_role(mailxx::imap::folder_role actual, mailxx::imap::folder_role expected)
{
    BOOST_TEST(static_cast<int>(actual) == static_cast<int>(expected));
}

} // namespace

BOOST_AUTO_TEST_CASE(special_use_roles)
{
    using mailxx::imap::folder_role;

    expect_role(role_of({"\\Inbox"}), folder_role::inbox);
    expect_role(role_of({"\\Sent"}), folder_role::sent);
    expect_role(role_of({"\\Drafts"}), folder_role::drafts);
    expect_role(role_of({"\\Trash"}), folder_role::trash);
    expect_role(role_of({"\\Junk"}), folder_role::junk);
    expect_role(role_of({"\\Archive"}), folder_role::archive);
    expect_role(role_of({"\\Flagged"}), folder_role::flagged);
    expect_role(role_of({"\\All"}), folder_role::all);
    expect_role(role_of({"\\Important"}), folder_role::important);

    expect_role(role_of({"Sent"}), folder_role::sent);
    expect_role(role_of({"\\sent"}), folder_role::sent);
    expect_role(role_of({"\\SENT"}), folder_role::sent);

    expect_role(role_of({"\\HasNoChildren"}), folder_role::none);
    expect_role(role_of({"\\Noinferiors"}), folder_role::none);
    expect_role(role_of({"\\HasChildren"}), folder_role::none);
    expect_role(role_of({}), folder_role::none);
    expect_role(role_of({"\\HasNoChildren", "\\Sent", "\\Trash"}), folder_role::sent);
}

BOOST_AUTO_TEST_CASE(parse_status_subset_with_highestmodseq)
{
    const auto parsed = mailxx::imap::parse_status(
        R"(* STATUS "INBOX" (UNSEEN 1 HIGHESTMODSEQ 12))");
    BOOST_REQUIRE(parsed.has_value());
    BOOST_TEST(!parsed->messages.has_value());
    BOOST_TEST(!parsed->recent.has_value());
    BOOST_TEST(parsed->unseen.has_value());
    BOOST_TEST(*parsed->unseen == 1u);
    BOOST_TEST(!parsed->uid_next.has_value());
    BOOST_TEST(!parsed->uid_validity.has_value());
    BOOST_TEST(parsed->highest_modseq.has_value());
    BOOST_TEST(*parsed->highest_modseq == 12ull);
}

BOOST_AUTO_TEST_CASE(parse_status_full_line_any_order_and_atom_mailbox)
{
    const auto parsed = mailxx::imap::parse_status(
        "* status INBOX (UIDVALIDITY 9 foo 8 RECENT 0 UIDNEXT 4 messages 3 HIGHESTMODSEQ 4294967296 UNSEEN 1)");
    BOOST_REQUIRE(parsed.has_value());
    BOOST_TEST(*parsed->messages == 3u);
    BOOST_TEST(*parsed->recent == 0u);
    BOOST_TEST(*parsed->unseen == 1u);
    BOOST_TEST(*parsed->uid_next == 4u);
    BOOST_TEST(*parsed->uid_validity == 9u);
    BOOST_TEST(*parsed->highest_modseq == 4294967296ull);

    const auto quoted = mailxx::imap::parse_status(
        R"(* STATUS "INBOX" (MESSAGES 3 UNSEEN 1 RECENT 0 UIDNEXT 4 UIDVALIDITY 9 HIGHESTMODSEQ 12))");
    BOOST_REQUIRE(quoted.has_value());
    BOOST_TEST(*quoted->messages == 3u);
    BOOST_TEST(*quoted->recent == 0u);
    BOOST_TEST(*quoted->unseen == 1u);
    BOOST_TEST(*quoted->uid_next == 4u);
    BOOST_TEST(*quoted->uid_validity == 9u);
    BOOST_TEST(*quoted->highest_modseq == 12ull);
}

BOOST_AUTO_TEST_CASE(parse_status_rejects_non_status_and_malformed_numbers)
{
    BOOST_TEST(!mailxx::imap::parse_status("* OK [UNSEEN 1]").has_value());
    BOOST_TEST(!mailxx::imap::parse_status("* SEARCH 1 2").has_value());
    BOOST_TEST(!mailxx::imap::parse_status("* STATUS INBOX (MESSAGES xyz)").has_value());
    BOOST_TEST(!mailxx::imap::parse_status("* STATUS INBOX (MESSAGES 4294967296)").has_value());
    BOOST_TEST(!mailxx::imap::parse_status("* STATUS INBOX (HIGHESTMODSEQ 18446744073709551616)").has_value());
    BOOST_TEST(!mailxx::imap::parse_status("* STATUS INBOX (FOO)").has_value());
}
