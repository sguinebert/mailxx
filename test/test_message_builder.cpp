#define BOOST_TEST_MODULE message_builder_test

#include <boost/test/unit_test.hpp>
#include <mailxx/mime/message_builder.hpp>

using mailxx::message_builder;

BOOST_AUTO_TEST_CASE(utf8_alternatives_and_attachment_round_trip)
{
    const std::string subject = "R\xc3\xa9sum\xc3\xa9";
    const std::string name = "Zo\xc3\xab";
    auto msg = message_builder().from(name, "alice@example.test")
        .to("Bob", "bob@example.test").cc("cc@example.test").bcc("private@example.test")
        .subject(subject).text("Hello").html("<p>Hello</p>")
        .attach("aleph0.png", {mailxx::mime::media_type_t::IMAGE, "png"}).build();
    BOOST_REQUIRE(msg);
    std::string wire;
    BOOST_REQUIRE(msg->format(wire));
    BOOST_CHECK(wire.find("private@example.test") == wire.npos);
    BOOST_CHECK(wire.find("cc@example.test") != wire.npos);
    BOOST_CHECK(wire.find("multipart/mixed") < wire.find("multipart/alternative"));
    mailxx::message parsed;
    BOOST_REQUIRE(parsed.parse(wire));
    BOOST_CHECK_EQUAL(parsed.subject(), subject);
    BOOST_REQUIRE(!parsed.from().addresses.empty());
    BOOST_CHECK_EQUAL(parsed.from().addresses[0].name.buffer, name);
    auto parts = parsed.parts();
    BOOST_REQUIRE_EQUAL(parts.size(), 2u);
    BOOST_CHECK_EQUAL(parts[0].content_type().media_subtype(), "alternative");
    BOOST_CHECK(!parts[0].boundary().empty());
    auto alternatives = parts[0].parts();
    BOOST_REQUIRE_EQUAL(alternatives.size(), 2u);
    BOOST_CHECK_EQUAL(alternatives[0].content_type().media_subtype(), "plain");
    BOOST_CHECK_EQUAL(alternatives[1].content_type().media_subtype(), "html");
    BOOST_CHECK_EQUAL(parts[1].name().buffer, "aleph0.png");
    BOOST_CHECK_EQUAL(parsed.attachments_size(), 1u);
}

BOOST_AUTO_TEST_CASE(no_subject_still_separates_headers_and_body)
{
    auto msg = message_builder().from("alice@example.test").to("bob@example.test").text("Body").build();
    BOOST_REQUIRE(msg);
    std::string wire;
    BOOST_REQUIRE(msg->format(wire));
    BOOST_CHECK(wire.find("Subject:") == wire.npos);
    BOOST_CHECK(wire.find("\r\n\r\nBody") != wire.npos);
    mailxx::message parsed;
    BOOST_REQUIRE(parsed.parse(wire));
    BOOST_CHECK_EQUAL(parsed.content(), "Body");
}

BOOST_AUTO_TEST_CASE(attachment_open_is_deferred_and_bodies_are_optional)
{
    message_builder builder;
    builder.from("alice@example.test").to("bob@example.test");
    auto html = builder.html("<b>test</b>").build();
    BOOST_REQUIRE(html);
    BOOST_CHECK_EQUAL(html->content_type().media_subtype(), "html");
    auto attached = builder.attach("not-created-yet.pdf").build();
    BOOST_REQUIRE(attached);
    auto parts = attached->parts();
    BOOST_REQUIRE_EQUAL(parts.size(), 2u);
    BOOST_CHECK_EQUAL(parts[1].content_type().media_subtype(), "pdf");
    BOOST_CHECK_EQUAL(html->attachments_size(), 0u);
}

BOOST_AUTO_TEST_CASE(rejects_missing_or_unsafe_headers)
{
    message_builder builder;
    BOOST_CHECK(!builder.build());
    builder.from("a@example.test");
    BOOST_CHECK(!builder.build());
    BOOST_CHECK(!builder.to("invalid").build());
    auto valid = [] { return message_builder().from("a@example.test").to("b@example.test"); };
    BOOST_CHECK(!valid().subject("hello\r\nCc: injected").build());
    BOOST_CHECK(!valid().from("a\n", "a@example.test").build());
    BOOST_CHECK(!valid().bcc("b@example.test\r\n").build());
    BOOST_CHECK(!valid().attach("x\n.pdf").build());
}
