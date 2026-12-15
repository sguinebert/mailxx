/*

test_imap_mailbox_name.cpp
--------------------------

Copyright (C) 2025, Sylvain Guinebert (github.com/sguinebert).

Distributed under the MIT license, see the accompanying file LICENSE or
copy at https://opensource.org/licenses/MIT.

*/


#define BOOST_TEST_MODULE imap_mailbox_name_test

#include <string>
#include <string_view>

#include <boost/test/unit_test.hpp>

#include <mailxx/imap/mailbox_name.hpp>


namespace
{

std::string strip_surrounding_quotes(std::string_view quoted)
{
    if (quoted.size() >= 2 && quoted.front() == '"' && quoted.back() == '"')
        return std::string(quoted.substr(1, quoted.size() - 2));
    return std::string(quoted);
}

} // namespace


BOOST_AUTO_TEST_CASE(ascii_inbox_matches_both_modes_and_to_mailbox)
{
    using mailxx::imap::encode_mailbox_name;
    using mailxx::imap::mailbox_encoding;

    auto legacy = mailxx::imap::to_mailbox("INBOX");
    auto mutf7 = encode_mailbox_name("INBOX", mailbox_encoding::modified_utf7);
    auto utf8 = encode_mailbox_name("INBOX", mailbox_encoding::utf8);

    BOOST_REQUIRE(legacy);
    BOOST_REQUIRE(mutf7);
    BOOST_REQUIRE(utf8);
    BOOST_TEST(mutf7.value() == legacy.value());
    BOOST_TEST(utf8.value() == legacy.value());
    BOOST_TEST(mutf7.value() == "\"INBOX\"");
}

BOOST_AUTO_TEST_CASE(non_ascii_mailbox_differs_by_encoding)
{
    using mailxx::imap::encode_mailbox_name;
    using mailxx::imap::mailbox_encoding;

    const std::string boite = "Bo\xC3\xAEte";
    auto legacy = mailxx::imap::to_mailbox(boite);
    auto mutf7 = encode_mailbox_name(boite, mailbox_encoding::modified_utf7);
    auto utf8 = encode_mailbox_name(boite, mailbox_encoding::utf8);

    BOOST_REQUIRE(legacy);
    BOOST_REQUIRE(mutf7);
    BOOST_REQUIRE(utf8);
    BOOST_TEST(mutf7.value() == legacy.value());
    BOOST_TEST(utf8.value() != mutf7.value());
    BOOST_TEST(utf8.value() == "\"Bo\xC3\xAEte\"");
}

BOOST_AUTO_TEST_CASE(round_trip_both_encodings)
{
    using mailxx::imap::decode_mailbox_name;
    using mailxx::imap::encode_mailbox_name;
    using mailxx::imap::mailbox_encoding;

    const std::string names[] = {"INBOX", "Bo\xC3\xAEte", "A&B", ""};

    for (const std::string& name : names)
    {
        for (auto encoding : {mailbox_encoding::modified_utf7, mailbox_encoding::utf8})
        {
            auto encoded = encode_mailbox_name(name, encoding);
            BOOST_REQUIRE(encoded);
            auto decoded = decode_mailbox_name(strip_surrounding_quotes(*encoded), encoding);
            BOOST_REQUIRE(decoded);
            BOOST_TEST(decoded.value() == name);
        }
    }
}

BOOST_AUTO_TEST_CASE(utf8_encode_keeps_ampersand)
{
    using mailxx::imap::encode_mailbox_name;
    using mailxx::imap::mailbox_encoding;

    auto utf8 = encode_mailbox_name("A&B", mailbox_encoding::utf8);
    auto mutf7 = encode_mailbox_name("A&B", mailbox_encoding::modified_utf7);

    BOOST_REQUIRE(utf8);
    BOOST_REQUIRE(mutf7);
    BOOST_TEST(utf8.value() == "\"A&B\"");
    BOOST_TEST(utf8.value().find("&-") == std::string::npos);
    BOOST_TEST(mutf7.value().find("&-") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(crlf_and_nul_are_rejected)
{
    using mailxx::imap::decode_mailbox_name;
    using mailxx::imap::encode_mailbox_name;
    using mailxx::imap::mailbox_encoding;

    const std::string_view bad[] = {
        std::string_view("IN\rBOX"),
        std::string_view("IN\nBOX"),
        std::string_view("IN\0BOX", 6),
    };

    for (std::string_view name : bad)
    {
        for (auto encoding : {mailbox_encoding::modified_utf7, mailbox_encoding::utf8})
        {
            auto encoded = encode_mailbox_name(name, encoding);
            BOOST_REQUIRE(!encoded);
            BOOST_TEST(encoded.error().code == mailxx::errc::codec_invalid_input);

            auto decoded = decode_mailbox_name(name, encoding);
            BOOST_REQUIRE(!decoded);
            BOOST_TEST(decoded.error().code == mailxx::errc::codec_invalid_input);
        }
    }
}
