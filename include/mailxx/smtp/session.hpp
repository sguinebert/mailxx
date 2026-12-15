#pragma once

#include <memory>
#include <string>
#include <utility>
#include <mailxx/detail/secure_clear.hpp>
#include <mailxx/smtp/client.hpp>

namespace mailxx::smtp
{

struct session_options
{
    std::string host;
    unsigned short port = 587;
    net::tls_mode security = net::tls_mode::starttls;
    std::string username;
    std::string password; ///< Supply an access token when method is xoauth2.
    auth_method method = auth_method::auto_detect;
    net::tls_options tls;
    timeout_config timeouts;
};

/// Lazily connect and reuse one authenticated SMTP client. A session owns
/// its credentials until destruction and never retries a submission.
class session
{
public:
    explicit session(asio::any_io_executor executor, session_options config)
        : executor_(std::move(executor)), config_(std::move(config)), mutex_(executor_)
    {
    }

    explicit session(asio::io_context& io, session_options config)
        : session(io.get_executor(), std::move(config))
    {
    }

    ~session() { mailxx::detail::secure_clear(config_.password); }

    asio::awaitable<submission> send(const message& msg, envelope_ext env = {}, submission_options opts = {})
    {
        auto guard = co_await mutex_.lock();
        if (!guard)
            co_return submission{.error = std::move(guard).error()};

        // Release ownership back to the session only at a command boundary.
        auto connection = std::move(active_);
        if (!connection)
        {
            options settings;
            settings.auto_starttls = true;
            settings.tls = config_.tls;
            settings.timeouts = config_.timeouts;
            connection = std::make_unique<client>(executor_, std::move(settings));
            auto ready = co_await open(*connection);
            if (!ready)
                co_return submission{.error = std::move(ready).error()};
        }
        auto report = co_await connection->submit(msg, std::move(env), std::move(opts));
        if (report.state == submission_state::accepted ||
            (report.state == submission_state::rejected && report.server.status != 421))
            active_ = std::move(connection);
        co_return report;
    }

    asio::awaitable<result_void> quit()
    {
        auto guard = co_await mutex_.lock();
        if (!guard)
            co_return fail_void(std::move(guard).error());
        if (auto connection = std::move(active_))
            MAILXX_TRY_CO_AWAIT(connection->quit());
        co_return ok();
    }

private:
    asio::awaitable<result_void> open(client& connection)
    {
        if (config_.host.empty() || !config_.port)
            co_return fail_void(errc::smtp_invalid_state, "SMTP host and port are required.");
        if (config_.username.empty() != config_.password.empty())
            co_return fail_void(errc::smtp_invalid_state, "Both username and secret are required.");
        if (!config_.username.empty() && config_.security == net::tls_mode::none)
            co_return fail_void(errc::smtp_invalid_state, "SMTP session authentication requires TLS.");

        MAILXX_TRY_CO_AWAIT(connection.connect(config_.host, config_.port, config_.security, &context_));
        if (config_.security != net::tls_mode::starttls)
        {
            MAILXX_TRY_CO_AWAIT(connection.read_greeting());
            MAILXX_TRY_CO_AWAIT(connection.ehlo());
        }
        if (!config_.username.empty())
            MAILXX_TRY_CO_AWAIT(connection.authenticate(config_.username, config_.password, config_.method));
        co_return ok();
    }

    asio::any_io_executor executor_;
    session_options config_;
    mailxx::detail::async_mutex mutex_;
    asio::ssl::context context_{asio::ssl::context::tls_client};
    std::unique_ptr<client> active_;
};

} // namespace mailxx::smtp
