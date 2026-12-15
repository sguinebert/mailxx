#define BOOST_TEST_MODULE asio_attachment_test

#include <filesystem>
#include <future>
#include <random>
#include <string>
#include <boost/test/unit_test.hpp>
#include <mailxx/detail/message_stream.hpp>
#include <mailxx/mime/message_builder.hpp>

#if defined(__linux__)
# if defined(MAILXX_USE_STANDALONE_ASIO) && !defined(ASIO_HAS_IO_URING)
#  error "Linux file transfers require standalone Asio with io_uring"
# elif !defined(MAILXX_USE_STANDALONE_ASIO) && !defined(BOOST_ASIO_HAS_IO_URING)
#  error "Linux file transfers require Boost.Asio with io_uring"
# endif
#endif

namespace net = mailxx::asio;
namespace fs = std::filesystem;

#if defined(MAILXX_HAS_ASIO_FILE)
BOOST_AUTO_TEST_CASE(asio_file_round_trip_preserves_binary_attachment)
{
    net::io_context ctx;
    const auto path = fs::temp_directory_path() /
        ("mailxx-attachment-" + std::to_string(std::random_device{}()) + ".bin");
    // Open and close outside io_context::run(). Never overwrite an existing
    // file, even if another test happens to generate the same name.
    net::stream_file output(ctx);
    net::error_code ec;
    output.open(path.string(), net::stream_file::write_only | net::stream_file::create |
        net::stream_file::exclusive, ec);
    BOOST_REQUIRE_MESSAGE(!ec, ec.message());
    struct temporary_file
    {
        fs::path path;
        ~temporary_file()
        {
            std::error_code ignored;
            fs::remove(path, ignored);
        }
    } cleanup{path};

    std::string bytes(64 * 1024 + 19, '\0');
    for (std::size_t i = 0; i < bytes.size(); ++i)
        bytes[i] = static_cast<char>(i % 256);
    auto write = net::co_spawn(ctx, [&]() -> net::awaitable<std::size_t> {
        co_return co_await net::async_write(output, net::buffer(bytes), net::use_awaitable);
    }, net::use_future);
    ctx.run();
    output.close(ec);
    BOOST_REQUIRE_MESSAGE(!ec, ec.message());
    BOOST_REQUIRE_EQUAL(write.get(), bytes.size());

    auto msg = mailxx::message_builder().from("alice@example.test").to("bob@example.test")
        .text("Binary attachment").attach(path).build();
    BOOST_REQUIRE(msg);
    std::string wire;
    std::size_t declared = 0;
    ctx.restart();
    auto read = net::co_spawn(ctx, [&]() -> net::awaitable<mailxx::result_void> {
        mailxx::detail::message_stream stream;
        MAILXX_TRY_CO_AWAIT(stream.prepare(*msg));
        declared = stream.size();
        co_return co_await stream.write_to([&](std::string_view block) -> net::awaitable<mailxx::result_void> {
            wire.append(block);
            co_return mailxx::ok();
        });
    }, net::use_future);
    ctx.run();
    auto rendered = read.get();
    if (!rendered)
        BOOST_FAIL(rendered.error().message);
    BOOST_REQUIRE_EQUAL(wire.size(), declared);
    mailxx::message parsed;
    auto parsed_result = parsed.parse(wire);
    if (!parsed_result)
        BOOST_FAIL(parsed_result.error().message << " " << parsed_result.error().detail);
    auto parts = parsed.parts();
    BOOST_REQUIRE_EQUAL(parts.size(), 2u);
    BOOST_CHECK(parts.back().content() == bytes);
}
#else
BOOST_AUTO_TEST_CASE(existing_file_requires_a_native_asio_backend)
{
    BOOST_REQUIRE(fs::is_regular_file("aleph0.png"));
    auto msg = mailxx::message_builder().from("alice@example.test").to("bob@example.test")
        .text("Binary attachment").attach("aleph0.png").build();
    BOOST_REQUIRE(msg);
    net::io_context ctx;
    mailxx::detail::message_stream stream;
    auto task = net::co_spawn(ctx, stream.prepare(*msg), net::use_future);
    ctx.run();
    auto prepared = task.get();
    BOOST_REQUIRE(!prepared);
    BOOST_CHECK(prepared.error().code == mailxx::errc::file_io_unavailable);
}
#endif
