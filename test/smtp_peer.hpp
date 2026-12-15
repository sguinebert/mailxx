#pragma once

#include <future>
#include <boost/test/unit_test.hpp>
#include <mailxx/smtp/client.hpp>

namespace asio = mailxx::asio;
namespace smtp = mailxx::smtp;
using tcp = asio::ip::tcp;
using namespace std::chrono_literals;

namespace
{
struct peer
{
    explicit peer(tcp::acceptor& listener, std::string capabilities = "250 OK\r\n")
        : socket(listener.accept())
    {
        respond("220 localhost\r\n");
        read_line();
        respond(capabilities);
    }

    void respond(std::string_view text) { asio::write(socket, asio::buffer(text)); }

    std::string read_line()
    {
        asio::read_until(socket, pending, "\r\n");
        std::string line;
        std::getline(std::istream(&pending), line);
        line.pop_back();
        return line;
    }

    void expect(std::string_view prefix, std::string_view response)
    {
        const auto cmd = read_line();
        BOOST_CHECK_MESSAGE(cmd.starts_with(prefix), cmd);
        respond(response);
    }

    void accept_envelope()
    {
        expect("MAIL FROM:", "250 OK\r\n");
        expect("RCPT TO:", "250 OK\r\n");
    }

    std::string receive_data()
    {
        expect("DATA", "354 start\r\n");
        std::string data;
        for (;;)
        {
            auto line = read_line();
            if (line == ".")
                return data;
            data.append(line).append("\r\n");
        }
    }

    tcp::socket socket;
    asio::streambuf pending;
};

} // namespace
