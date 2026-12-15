/*

pop3s_attachment.cpp
--------------------

Fetches attachments of a message from a POP3 server via TLS.

For this sample to be executed properly, use the message sent by `smtps_attachment.cpp`.


Copyright (C) 2025, Sylvain Guinebert (github.com/sguinebert).

Distributed under the MIT license, see the accompanying file LICENSE or
copy at https://opensource.org/licenses/MIT.

*/


#include <sstream>
#include <iostream>
#include <string>
#include <boost/asio.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/use_awaitable.hpp>
#include "example_util.hpp"
#include <mailxx/mime/message.hpp>
#include <mailxx/net/tls_mode.hpp>
#include <mailxx/pop3/client.hpp>


using mailxx::codec;
using mailxx::message;
using mailxx::string_t;
using mailxx::pop3::client;
using std::cout;
using std::endl;
using std::string;

// RETR has already decoded these parts into memory. Choose the output paths
// locally and refuse to replace existing files.
static mailxx::asio::awaitable<mailxx::result<string_t>> save_part(
    const message& parsed, std::size_t index, const char* path)
{
#if defined(MAILXX_HAS_ASIO_FILE)
    namespace asio = mailxx::asio;
    string_t name;
    std::ostringstream bytes;
    MAILXX_CO_TRY_VOID(parsed.attachment(index, bytes, name));
    asio::stream_file output(co_await asio::this_coro::executor);
    // Asio exposes only synchronous open. The metadata executor performs
    // that one operation. All payload writes run via the file's executor.
    static asio::thread_pool metadata(1);
    auto opened = co_await asio::co_spawn(metadata, [&]() -> asio::awaitable<asio::error_code> {
        asio::error_code ec;
        output.open(path, asio::stream_file::write_only | asio::stream_file::create | asio::stream_file::exclusive, ec);
        co_return ec;
    }, asio::use_awaitable);
    if (opened)
        co_return mailxx::fail<string_t>(mailxx::errc::file_io_failed, "Cannot create file.", path, opened);
    auto [ec, count] = co_await asio::async_write(output, asio::buffer(bytes.view()), asio::use_nothrow_awaitable);
    if (ec)
        co_return mailxx::fail<string_t>(mailxx::errc::file_io_failed, "Cannot save attachment.", path, ec);
    co_return name;
#else
    co_return mailxx::fail<string_t>(mailxx::errc::file_io_unavailable, "Asio file support is unavailable.");
#endif
}


int main()
{
    boost::asio::io_context io_ctx;
    boost::asio::ssl::context ssl_ctx(boost::asio::ssl::context::tls_client);

    boost::asio::co_spawn(io_ctx,
        [&]() -> boost::asio::awaitable<void>
        {
            mailxx::pop3::options options;
            options.tls.use_default_verify_paths = true;
            options.tls.verify = mailxx::net::verify_mode::peer;
            options.tls.verify_host = true;

            client conn(io_ctx.get_executor(), options);
            if (auto connect_res = co_await conn.connect("pop3.mailserver.com", "995",
                mailxx::net::tls_mode::implicit, &ssl_ctx, "pop3.mailserver.com"); !connect_res)
            {
                print_error(connect_res.error());
                co_return;
            }
            if (auto greeting_res = co_await conn.read_greeting(); !greeting_res)
            {
                print_error(greeting_res.error());
                co_return;
            }
            // modify to use real account
            if (auto login_res = co_await conn.login("mailxx@mailserver.com", "mailxxpass"); !login_res)
            {
                print_error(login_res.error());
                co_return;
            }

            auto retr_res = co_await conn.retr(1);
            if (!retr_res)
            {
                print_error(retr_res.error());
                co_return;
            }
            std::string raw = retr_res.value();
            message msg;
            msg.line_policy(codec::line_len_policy_t::RECOMMENDED);
            auto parse_res = msg.parse(raw);
            if (!parse_res)
            {
                print_error(parse_res.error());
                co_return;
            }
            auto att1_res = co_await save_part(msg, 1, "alepho.png");
            if (!att1_res)
            {
                print_error(att1_res.error());
                co_return;
            }
            auto att2_res = co_await save_part(msg, 2, "infiniti.png");
            if (!att2_res)
            {
                print_error(att2_res.error());
                co_return;
            }
            cout << "Received message with subject `" << msg.subject() << "` and attached files `" <<
                *att1_res << "` and `" << *att2_res << "` saved as `alepho.png` and `infiniti.png`." << endl;

            if (auto quit_res = co_await conn.quit(); !quit_res)
            {
                print_error(quit_res.error());
                co_return;
            }
            co_return;
        },
        boost::asio::detached);

    io_ctx.run();
    return EXIT_SUCCESS;
}
