/*

smtp/client.hpp
---------------

Copyright (C) 2025, Sylvain Guinebert (github.com/sguinebert).

Distributed under the MIT license, see the accompanying file LICENSE or
copy at https://opensource.org/licenses/MIT.

*/


#pragma once

#include <chrono>
#include <cstddef>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include <unordered_set>
#include <utility>
#include <optional>
#include <cctype>
#include <charconv>
#include <system_error>
#include <array>

#include <mailxx/detail/asio_decl.hpp>
#include <mailxx/detail/log.hpp>
#include <mailxx/detail/oauth2_retry.hpp>
#include <mailxx/detail/message_stream.hpp>
#include <mailxx/detail/asio_error.hpp>
#include <mailxx/detail/result.hpp>

#include <mailxx/net/dialog.hpp>
#include <mailxx/net/loopback.hpp>
#include <mailxx/net/connect.hpp>
#include <mailxx/net/error_mapping.hpp>
#include <mailxx/net/tls_mode.hpp>
#include <mailxx/net/upgradable_stream.hpp>
#include <mailxx/mime/message.hpp>
#include <mailxx/mime/mailboxes.hpp>
#include <mailxx/codec/base64.hpp>
#include <mailxx/codec/codec.hpp>
#include <mailxx/detail/append.hpp>
#include <mailxx/detail/async_mutex.hpp>
#include <mailxx/detail/error_detail.hpp>
#include <mailxx/detail/sasl.hpp>
#include <mailxx/detail/sanitize.hpp>
#include <mailxx/detail/secure_clear.hpp>
#include <mailxx/detail/redact.hpp>
#include <mailxx/detail/reconnection.hpp>
#include <mailxx/oauth2/token_source.hpp>
#include <mailxx/smtp/types.hpp>
#include <mailxx/smtp/error_mapping.hpp>

namespace mailxx::smtp
{

using namespace mailxx::asio;

/// Reconnection policy alias for SMTP
using reconnection_policy = mailxx::detail::reconnection_policy;

class client
{
public:
    using executor_type = any_io_executor;
    using tcp_type = tcp;

    explicit client(executor_type executor, options opts = {})
        : executor_(executor),
          options_(std::move(opts)),
          mutex_(executor_)
    {
    }

    explicit client(io_context& context, options opts = {})
        : client(context.get_executor(), std::move(opts))
    {
    }

    executor_type get_executor() const { return executor_; }

    awaitable<mailxx::result<void>> connect(const std::string& host, unsigned short port)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await connect_impl(host, std::to_string(port), mailxx::net::tls_mode::none, nullptr, {});
    }

    awaitable<mailxx::result<void>> connect(const std::string& host, const std::string& service)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await connect_impl(host, service, mailxx::net::tls_mode::none, nullptr, {});
    }

    awaitable<mailxx::result<void>> connect(const std::string& host, unsigned short port, mailxx::net::tls_mode mode,
        ssl::context* tls_ctx = nullptr, std::string sni = {})
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await connect_impl(host, std::to_string(port), mode, tls_ctx, std::move(sni));
    }

    /**
     * Connect with explicit TLS mode.
     * If options.auto_starttls is enabled, performs greeting -> EHLO -> STARTTLS -> EHLO.
     */
    awaitable<mailxx::result<void>> connect(const std::string& host, const std::string& service, mailxx::net::tls_mode mode,
        ssl::context* tls_ctx = nullptr, std::string sni = {})
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await connect_impl(host, service, mode, tls_ctx, std::move(sni));
    }

    awaitable<mailxx::result<void>> read_greeting()
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await read_greeting_impl();
    }

    awaitable<mailxx::result<void>> ehlo(std::string domain = {})
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await ehlo_impl(std::move(domain));
    }

    /**
     * Upgrade the connection using STARTTLS.
     * After STARTTLS, EHLO must be issued again to refresh capabilities.
     */
    awaitable<mailxx::result<void>> start_tls(ssl::context& context, std::string sni = {})
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await start_tls_impl(context, std::move(sni));
    }

    awaitable<mailxx::result<void>> authenticate(const std::string& username, const std::string& password, auth_method method)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await authenticate_impl(username, password, method);
    }

    /**
     * Authenticate using OAuth2 access token.
     * Use this with Gmail, Outlook, and other OAuth2 providers.
     * 
     * @param username The email address
     * @param access_token The OAuth2 access token (not refresh token)
     */
    awaitable<mailxx::result<void>> authenticate_oauth2(const std::string& username, const std::string& access_token)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await authenticate_impl(username, access_token, auth_method::xoauth2);
    }

    awaitable<mailxx::result<void>> authenticate_oauth2(
        const std::string& username,
        mailxx::oauth2::token_source& source)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        auto auth = [&](const std::string& token) -> awaitable<mailxx::result<void>>
        {
            co_return co_await authenticate_impl(username, token, auth_method::xoauth2);
        };
        auto should_retry = [](const error_info& err)
        {
            return err.code == errc::smtp_auth_failed;
        };
        co_return co_await mailxx::detail::oauth2_auth_with_retry(source, auth, should_retry);
    }

    /// Detailed report for a formatted message. RCPT acceptance is separate
    /// from acceptance of the final message body.
    awaitable<submission> submit(const mailxx::message& msg, envelope_ext env = {},
        submission_options opts = {})
    {
        auto guard = co_await mutex_.lock();
        if (!guard)
            co_return failed_submission(std::move(guard).error());
        co_return co_await submit_impl(&msg, std::move(env), opts);
    }

    /// The original send overloads preserve result<reply> for existing callers.
    awaitable<mailxx::result<reply>> send(const mailxx::message& msg, const envelope& env = envelope{})
    {
        co_return (co_await submit(msg, env)).as_result();
    }

    /// Submit pre-serialized bytes, preserving MIME and using BDAT if advertised.
    awaitable<submission> send_frozen(std::span<const std::byte> mime, std::size_t announced_size, const envelope& env)
    {
        co_return co_await submit_frozen(mime, announced_size, env);
    }

    awaitable<submission> send_frozen(std::span<const std::byte> mime, std::size_t announced_size, const envelope_dsn& env)
    {
        co_return co_await submit_frozen(mime, announced_size, env);
    }

    awaitable<mailxx::result<reply>> send(const mailxx::message& msg, const envelope_dsn& env)
    {
        co_return (co_await submit(msg, env)).as_result();
    }

    awaitable<mailxx::result<reply>> send_streaming(const envelope& env, const mailxx::message& msg)
    {
        co_return co_await send(msg, env);
    }

    /**
     * Check if server supports DSN (RFC 3461).
     */
    bool supports_dsn() const
    {
        return capabilities_known_ && capabilities_.supports("DSN");
    }

    bool supports_chunking() const
    {
        return capabilities_known_ && capabilities_.supports("CHUNKING");
    }

    // ==================== SMTP Extensions ====================

    /**
     * Check if server supports SIZE extension (RFC 1870).
     */
    bool supports_size() const
    {
        return capabilities_known_ && capabilities_.supports("SIZE");
    }

    /**
     * Get server's maximum message size from SIZE extension.
     * @return Size limit (max_size = 0 if unlimited or not supported)
     */
    size_limit get_size_limit() const
    {
        if (!capabilities_known_)
            return {};
        
        const auto* params = capabilities_.parameters("SIZE");
        if (!params || params->empty())
            return {};
        
        const std::string& param = params->front();
        std::size_t value = 0;
        const char* begin = param.data();
        const char* end = begin + param.size();
        auto [ptr, ec] = std::from_chars(begin, end, value);
        if (ec != std::errc{} || ptr != end)
            return {};
        return {value};
    }

    /**
     * Check if server supports 8BITMIME extension (RFC 6152).
     * When supported, 8-bit content can be sent without Base64 encoding.
     */
    bool supports_8bitmime() const
    {
        return capabilities_known_ && capabilities_.supports("8BITMIME");
    }

    /**
     * Check if server supports SMTPUTF8 extension (RFC 6531).
     * When supported, UTF-8 characters can be used in email addresses.
     */
    bool supports_smtputf8() const
    {
        return capabilities_known_ && capabilities_.supports("SMTPUTF8");
    }

    /**
     * Send message with extended envelope options.
     * Automatically uses SIZE, 8BITMIME, and SMTPUTF8 extensions when available.
     * 
     * @param msg The message to send
     * @param env Extended envelope with extension options
     * @return Result containing server reply or error
     */
    awaitable<mailxx::result<reply>> send(const mailxx::message& msg, const envelope_ext& env)
    {
        co_return (co_await submit(msg, env)).as_result();
    }

    /**
     * Send message with progress callback for large attachments.
     * @param msg The message to send
     * @param env Optional envelope (sender/recipients override)
     * @param progress Callback invoked during upload
     */
    awaitable<mailxx::result<reply>> send_with_progress(
        const mailxx::message& msg, 
        const envelope& env,
        progress_callback_t progress)
    {
        submission_options opts;
        opts.progress = std::move(progress);
        co_return (co_await submit(msg, env, std::move(opts))).as_result();
    }

    /**
     * Check if server supports PIPELINING (RFC 2920).
     * PIPELINING allows sending multiple commands without waiting for responses.
     * @return true if PIPELINING is supported
     */
    bool supports_pipelining() const
    {
        return capabilities_known_ && capabilities_.supports("PIPELINING");
    }

    /**
     * Send message using PIPELINING if available (RFC 2920).
     * Sends MAIL FROM and all RCPT TO commands in one batch, then reads responses.
     * Falls back to sequential mode if PIPELINING not supported.
     * 
     * @param msg The message to send
     * @param env Optional envelope (sender/recipients override)
     * @return Result containing reply from final DATA command or error
     */
    awaitable<mailxx::result<reply>> send_pipelined(const mailxx::message& msg, const envelope& env = envelope{})
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        submission_options opts;
        opts.pipelining = true;
        opts.allow_partial = supports_pipelining();
        co_return (co_await submit_impl(&msg, env, opts)).as_result();
    }

    awaitable<mailxx::result<reply>> noop()
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        if (state_ == state::disconnected)
            co_return fail<reply>(errc::smtp_invalid_state, "Connection is not established.", state_detail("NOOP"));
        co_return co_await command_impl("NOOP");
    }

    awaitable<mailxx::result<reply>> rset()
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        if (state_ == state::disconnected)
            co_return fail<reply>(errc::smtp_invalid_state, "Connection is not established.", state_detail("RSET"));
        co_return co_await command_impl("RSET");
    }

    awaitable<mailxx::result<reply>> quit()
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        if (state_ == state::disconnected)
            co_return fail<reply>(errc::smtp_invalid_state, "Connection is not established.", state_detail("QUIT"));
        auto rep_res = co_await command_impl("QUIT");
        if (!rep_res)
            co_return rep_res;
        reply rep = std::move(*rep_res);
        disconnect();
        co_return rep;
    }

    const capabilities& server_capabilities() const { return capabilities_; }

    [[nodiscard]] std::optional<std::array<std::uint8_t, 32>> peer_certificate_sha256() const
    {
        if (!dialog_.has_value())
            return std::nullopt;
        return dialog_->stream().peer_certificate_sha256();
    }

    // The client does not keep the password. send_with_reconnection receives
    // credentials from the caller on each retry. The pool still calls this.
    void clear_secrets() {}

    // ==================== Auto-Reconnection ====================

    /**
     * Set reconnection policy for automatic reconnection on failures.
     * @param policy The reconnection policy to use
     */
    void set_reconnection_policy(reconnection_policy policy)
    {
        reconnection_policy_ = std::move(policy);
    }

    /**
     * Get current reconnection policy.
     */
    const reconnection_policy& reconnection_policy_config() const
    {
        return reconnection_policy_;
    }

    /**
     * Check if auto-reconnection is enabled.
     */
    bool auto_reconnection_enabled() const
    {
        return reconnection_policy_.enabled;
    }

    /// Retry only if the message could not yet have been accepted. An existing
    /// TLS session requires a caller-owned context to restore the same mode.
    using reconnect_credentials = std::tuple<std::string, std::string, auth_method>;

    awaitable<mailxx::result<reply>> send_with_reconnection(
        const mailxx::message& msg, const envelope& env,
        std::optional<reconnect_credentials> credentials = std::nullopt, ssl::context* tls_ctx = nullptr)
    {
        co_return (co_await submit_with_reconnection(msg, env, std::move(credentials), tls_ctx)).as_result();
    }

    awaitable<submission> submit_with_reconnection(const mailxx::message& msg, envelope_ext env,
        std::optional<reconnect_credentials> credentials = std::nullopt, ssl::context* tls_ctx = nullptr,
        submission_options opts = {})
    {
        mailxx::detail::secret_guard wipe(credentials ? &std::get<1>(*credentials) : nullptr);
        auto guard = co_await mutex_.lock();
        if (!guard)
            co_return failed_submission(std::move(guard).error());

        const auto mode = active_tls_mode_;
        const auto sni = active_sni_;
        const bool authenticated = state_ == state::authenticated;
        unsigned int attempt = 0;
        auto report = co_await submit_impl(&msg, env, opts);
        while (reconnection_policy_.enabled && report.state == submission_state::not_submitted &&
               report.error && is_connection_error(*report.error))
        {
            // Never replay over a downgraded or unauthenticated connection.
            if ((mode != net::tls_mode::none && !tls_ctx) || (authenticated && !credentials))
                co_return report;
            ++attempt;
            if (reconnection_policy_.max_attempts && attempt > reconnection_policy_.max_attempts)
            {
                if (reconnection_policy_.on_reconnect_failed)
                    reconnection_policy_.on_reconnect_failed(*report.error);
                co_return report;
            }
            const auto delay = reconnection_policy_.calculate_delay(attempt);
            if (reconnection_policy_.on_reconnect_attempt && !reconnection_policy_.on_reconnect_attempt(attempt, delay))
                co_return report;

            steady_timer timer(executor_, delay);
            auto [ec] = co_await timer.async_wait(use_nothrow_awaitable);
            if (ec)
                co_return failed_submission(mailxx::error_from_asio(ec));
            auto ready = co_await reconnect_impl(mode, sni, tls_ctx, credentials);
            if (!ready)
            {
                report = failed_submission(std::move(ready).error());
                disconnect();
                continue;
            }
            if (reconnection_policy_.on_reconnect_success)
                reconnection_policy_.on_reconnect_success();
            report = co_await submit_impl(&msg, env, opts);
        }
        co_return report;
    }

private:
    void disconnect()
    {
        dialog_.reset();
        state_ = state::disconnected;
        reset_capabilities();
        remote_host_.clear();
        active_tls_mode_ = net::tls_mode::none;
        active_sni_.clear();
    }

    awaitable<result_void> reconnect_impl(net::tls_mode mode, const std::string& sni,
        ssl::context* tls_ctx, const std::optional<reconnect_credentials>& credentials)
    {
        disconnect();
        const auto initial_mode = mode == net::tls_mode::implicit ? mode : net::tls_mode::none;
        MAILXX_TRY_CO_AWAIT(connect_impl(saved_host_, saved_service_, initial_mode, tls_ctx, sni));
        MAILXX_TRY_CO_AWAIT(read_greeting_impl());
        MAILXX_TRY_CO_AWAIT(ehlo_impl({}));
        if (mode == net::tls_mode::starttls)
        {
            MAILXX_TRY_CO_AWAIT(start_tls_impl(*tls_ctx, sni));
            MAILXX_TRY_CO_AWAIT(ehlo_impl({}));
        }
        if (credentials)
        {
            const auto& [user, secret, method] = *credentials;
            MAILXX_TRY_CO_AWAIT(authenticate_impl(user, secret, method));
        }
        co_return mailxx::ok();
    }

    /// Check if an error indicates a connection failure
    [[nodiscard]] static bool is_connection_error(const error_info& err) noexcept
    {
        switch (err.code)
        {
            case errc::net_resolve_failed:
            case errc::net_connect_failed:
            case errc::net_connection_refused:
            case errc::net_connection_reset:
            case errc::net_io_failed:
            case errc::net_timeout:
            case errc::net_eof:
                return true;
            default:
                return false;
        }
    }

    enum class state
    {
        disconnected,
        connected,
        greeted,
        ehlo_done,
        tls,
        authenticated
    };

    using dialog_type = mailxx::net::dialog<mailxx::net::upgradable_stream>;

    static bool allows_helo_fallback(int status) noexcept
    {
        return status == 500 || status == 502 || status == 504;
    }

    bool has_greeting() const noexcept
    {
        return state_ != state::disconnected && state_ != state::connected;
    }

    bool has_helo_or_ehlo() const noexcept
    {
        return state_ == state::ehlo_done || state_ == state::authenticated || helo_only_;
    }

    [[nodiscard]] mailxx::result<void> ensure_data_permitted() const
    {
        if (!data_unresolved_)
            return mailxx::ok();
        return mailxx::fail_void(errc::smtp_invalid_state,
            "DATA is refused after an unresolved submission.",
            state_detail("DATA"));
    }

    void reset_capabilities() noexcept
    {
        capabilities_.entries.clear();
        capabilities_known_ = false;
        helo_only_ = false;
        server_name_.clear();
    }

    [[nodiscard]] static const char* state_to_string(state value) noexcept
    {
        switch (value)
        {
            case state::disconnected: return "disconnected";
            case state::connected: return "connected";
            case state::greeted: return "greeted";
            case state::ehlo_done: return "ehlo_done";
            case state::tls: return "tls";
            case state::authenticated: return "authenticated";
        }
        return "unknown";
    }

    [[nodiscard]] std::string peer_label(std::string_view host = {}, std::string_view service = {}) const
    {
        std::string_view peer_host = host.empty() ? std::string_view(saved_host_) : host;
        std::string_view peer_service = service.empty() ? std::string_view(saved_service_) : service;
        if (peer_host.empty() && peer_service.empty())
            return {};

        std::string out;
        out.reserve(peer_host.size() + peer_service.size() + 1);
        if (!peer_host.empty())
            out.append(peer_host.data(), peer_host.size());
        if (!peer_service.empty())
        {
            if (!out.empty())
                out.push_back(':');
            out.append(peer_service.data(), peer_service.size());
        }
        return out;
    }

    void append_peer_detail(mailxx::detail::error_detail& detail, std::string_view host = {}, std::string_view service = {}) const
    {
        std::string peer = peer_label(host, service);
        if (peer.empty())
            return;
        detail.add("peer", peer);
    }

    [[nodiscard]] std::string_view smtp_host() const
    {
        if (!remote_host_.empty())
            return remote_host_;
        return saved_host_;
    }

    [[nodiscard]] std::string_view smtp_service() const
    {
        return saved_service_;
    }

    [[nodiscard]] std::string smtp_detail(
        command_kind kind,
        std::string_view command,
        const reply& rep,
        std::string_view previous = {}) const
    {
        std::string redacted;
        if (!command.empty())
            redacted = mailxx::detail::redact_line(command);
        if (options_.redact_secrets_in_trace)
        {
            reply sanitized = rep;
            for (auto& line : sanitized.lines)
                line = mailxx::detail::redact_line(line);
            return mailxx::smtp::make_smtp_detail(smtp_host(), smtp_service(), kind, redacted, sanitized, previous).str();
        }
        return mailxx::smtp::make_smtp_detail(smtp_host(), smtp_service(), kind, redacted, rep, previous).str();
    }

    [[nodiscard]] static constexpr std::string_view smtp_reply_message(command_kind kind) noexcept
    {
        switch (kind)
        {
            case command_kind::auth: return "smtp auth failed";
            case command_kind::rcpt_to: return "smtp rcpt rejected";
            case command_kind::mail_from: return "smtp mail from rejected";
            case command_kind::data_cmd:
            case command_kind::data_body: return "smtp data rejected";
            case command_kind::ehlo: return "smtp ehlo failed";
            case command_kind::helo: return "smtp helo failed";
            default: return "smtp command failed";
        }
    }

    template<typename T>
    [[nodiscard]] mailxx::result<T> smtp_fail(
        command_kind kind,
        const reply& rep,
        std::string_view command,
        std::string_view previous = {}) const
    {
        return mailxx::fail<T>(
            map_smtp_reply(kind, rep.status),
            std::string(smtp_reply_message(kind)),
            smtp_detail(kind, command, rep, previous));
    }

    [[nodiscard]] std::string state_detail(std::string_view operation) const
    {
        mailxx::detail::error_detail detail;
        detail.add("proto", "SMTP");
        detail.add("operation", operation);
        detail.add("state", state_to_string(state_));
        append_peer_detail(detail);
        return detail.str();
    }

    [[nodiscard]] std::string command_detail(std::string_view command) const
    {
        mailxx::detail::error_detail detail;
        detail.add("proto", "SMTP");
        detail.add("command", mailxx::detail::redact_line(command));
        append_peer_detail(detail);
        return detail.str();
    }

    [[nodiscard]] std::string parse_error_detail(std::string_view command, std::string_view line) const
    {
        mailxx::detail::error_detail detail;
        detail.add("proto", "smtp");
        detail.add("command.line", mailxx::detail::redact_line(command));
        if (!line.empty())
            detail.add("line", line);
        append_peer_detail(detail);
        return detail.str();
    }

    [[nodiscard]] static std::string format_sys(const asio::error_code& ec)
    {
        std::string sys = ec.message();
        if (!sys.empty())
        {
            sys += " (";
            sys += std::to_string(ec.value());
            sys += ")";
        }
        else
        {
            sys = std::to_string(ec.value());
        }
        return sys;
    }

    [[nodiscard]] error_info make_net_error(
        const asio::error_code& ec,
        mailxx::net::io_stage stage,
        std::string_view operation,
        std::string_view host = {},
        std::string_view service = {}) const
    {
        const bool timeout_triggered = (ec == asio::error::timed_out);
        const errc code = mailxx::net::map_net_error(stage, ec, timeout_triggered);
        auto detail = mailxx::net::make_net_detail("SMTP", host, service, stage, operation);
        detail.add("sys", format_sys(ec));
        return mailxx::make_error(code, std::string(mailxx::to_string(code)), detail.str(), ec);
    }

    [[nodiscard]] mailxx::result<void> validate_no_crlf_or_nul(
        std::string_view value,
        const char* field,
        std::string_view host = {},
        std::string_view service = {}) const
    {
        if (!mailxx::detail::contains_crlf_or_nul(value))
            return mailxx::ok();
        std::string msg = "Invalid ";
        msg += field ? field : "value";
        msg += ": CR/LF or NUL not allowed.";
        mailxx::detail::error_detail detail;
        append_peer_detail(detail, host, service);
        return mailxx::fail<void>(errc::codec_invalid_input, std::move(msg), detail.str());
    }

    [[nodiscard]] mailxx::result<std::string> resolve_sni(std::string_view host, std::string sni) const
    {
        if (sni.empty())
            sni.assign(host.begin(), host.end());
        auto check = validate_no_crlf_or_nul(sni, "sni", host);
        if (!check)
            return mailxx::fail<std::string>(std::move(check).error());
        return sni;
    }

    dialog_type& dialog()
    {
        return *dialog_;
    }

    void configure_trace()
    {
        if (!dialog_.has_value())
            return;
        dialog_->set_trace_protocol("SMTP");
        dialog_->set_trace_redaction(options_.redact_secrets_in_trace);
    }

    void trace_payload(std::string_view label, std::size_t bytes) const
    {
        auto& logger = mailxx::log::logger::instance();
        if (!logger.is_trace_enabled())
            return;
        std::string line;
        line.reserve(label.size() + 32);
        mailxx::detail::append_sv(line, label);
        mailxx::detail::append_sv(line, " payload bytes=");
        mailxx::detail::append_uint(line, static_cast<std::uint64_t>(bytes));
        if (options_.redact_secrets_in_trace)
            line = mailxx::detail::redact_line(line);
        logger.trace_protocol("SMTP", mailxx::log::direction::send, line);
    }

    awaitable<mailxx::result<void>> connect_impl(const std::string& host, const std::string& service,
        mailxx::net::tls_mode mode = mailxx::net::tls_mode::none,
        ssl::context* tls_ctx = nullptr, std::string sni = {})
    {
        if (state_ != state::disconnected)
            co_return fail_void(errc::smtp_invalid_state, "Connection is already established.", state_detail("CONNECT"));

        auto host_check = validate_no_crlf_or_nul(host, "host", host, service);
        if (!host_check)
            co_return host_check;
        auto service_check = validate_no_crlf_or_nul(service, "service", host, service);
        if (!service_check)
            co_return service_check;

        remote_host_ = host;

        // Save for auto-reconnection
        saved_host_ = host;
        saved_service_ = service;

        tcp_type::resolver resolver(executor_);
        auto [resolve_ec, endpoints] = co_await resolver.async_resolve(host, service, use_nothrow_awaitable);
        if (resolve_ec)
            co_return mailxx::fail<void>(make_net_error(resolve_ec, mailxx::net::io_stage::resolve, "resolve", host, service));

        mailxx::net::upgradable_stream stream(executor_);
        if (options_.timeout)
            options_.timeouts.default_timeout = *options_.timeout;
        mailxx::asio::error_code connect_ec;
        if (options_.require_loopback)
        {
            const auto loopback = mailxx::net::loopback_endpoints(endpoints);
            if (loopback.empty())
                co_return fail_void(errc::net_connect_failed, "Loopback address required.", host);
            connect_ec = co_await mailxx::net::connect_with_timeout(
                stream.lowest_layer(), loopback, options_.timeouts.get_connect());
        }
        else
        {
            connect_ec = co_await mailxx::net::connect_with_timeout(
                stream.lowest_layer(), endpoints, options_.timeouts.get_connect());
        }
        if (connect_ec)
            co_return mailxx::fail<void>(make_net_error(connect_ec, mailxx::net::io_stage::connect, "connect", host, service));

        if (options_.require_loopback)
        {
            mailxx::asio::error_code remote_ec;
            const auto remote = stream.lowest_layer().remote_endpoint(remote_ec);
            if (remote_ec || !mailxx::net::is_loopback_address(remote.address()))
            {
                mailxx::asio::error_code close_ec;
                stream.lowest_layer().close(close_ec);
                co_return fail_void(errc::net_connect_failed, "Loopback address required.", host);
            }
        }

        if (mode == mailxx::net::tls_mode::implicit)
        {
            if (tls_ctx == nullptr)
                co_return fail_void(errc::smtp_invalid_state, "TLS context is required.", state_detail("CONNECT"));
            auto resolved_sni = resolve_sni(host, std::move(sni));
            if (!resolved_sni)
                co_return mailxx::fail<void>(std::move(resolved_sni).error());
            active_sni_ = *resolved_sni;
            auto tls_res = co_await stream.start_tls(*tls_ctx, std::move(*resolved_sni), options_.tls);
            if (!tls_res)
            {
                auto err = tls_res.error();
                if (err.detail.empty())
                {
                    mailxx::detail::error_detail detail;
                    append_peer_detail(detail, host, service);
                    err.detail = detail.str();
                }
                co_return mailxx::fail<void>(std::move(err));
            }
        }

        dialog_.emplace(std::move(stream), mailxx::net::DEFAULT_MAX_LINE_LENGTH, options_.timeouts.get_greeting());
        dialog_->set_peer(host, service);
        configure_trace();
        active_tls_mode_ = mode == net::tls_mode::implicit ? mode : net::tls_mode::none;
        state_ = state::connected;
        data_unresolved_ = false;
        reset_capabilities();

        if (mode == mailxx::net::tls_mode::starttls && options_.auto_starttls)
        {
            if (tls_ctx == nullptr)
                co_return fail_void(errc::smtp_invalid_state, "TLS context is required.", state_detail("STARTTLS"));
            MAILXX_TRY_CO_AWAIT(read_greeting_impl());
            MAILXX_TRY_CO_AWAIT(ehlo_impl({}));
            MAILXX_TRY_CO_AWAIT(start_tls_impl(*tls_ctx, std::move(sni)));
            MAILXX_TRY_CO_AWAIT(ehlo_impl({}));
        }
        co_return mailxx::ok();
    }

    awaitable<mailxx::result<void>> read_greeting_impl()
    {
        if (state_ != state::connected)
            co_return fail_void(errc::smtp_invalid_state, "Greeting requires an established connection.",
                state_detail("GREETING"));
        auto rep_res = co_await read_reply_impl("GREETING");
        if (!rep_res)
            co_return mailxx::fail<void>(std::move(rep_res).error());
        reply rep = std::move(*rep_res);
        if (rep.status != 220)
            co_return smtp_fail<void>(command_kind::greeting, rep, "GREETING");
        state_ = state::greeted;
        co_return mailxx::ok();
    }

    awaitable<mailxx::result<void>> ehlo_impl(std::string domain)
    {
        if (state_ != state::greeted && state_ != state::tls)
            co_return fail_void(errc::smtp_invalid_state, "EHLO requires a greeting.", state_detail("EHLO"));

        if (!domain.empty())
        {
            auto check = validate_no_crlf_or_nul(domain, "domain");
            if (!check)
                co_return check;
        }
        const std::string helo_name = domain.empty() ? default_hostname() : std::move(domain);
        {
            auto check = validate_no_crlf_or_nul(helo_name, "helo_name");
            if (!check)
                co_return check;
        }
        const std::string ehlo_cmd = "EHLO " + helo_name;
        auto rep_res = co_await command_impl(ehlo_cmd);
        if (!rep_res)
            co_return mailxx::fail<void>(std::move(rep_res).error());
        reply rep = std::move(*rep_res);
        if (!rep.is_positive_completion())
        {
            if (!allows_helo_fallback(rep.status))
                co_return smtp_fail<void>(command_kind::ehlo, rep, ehlo_cmd);

            const std::string helo_cmd = "HELO " + helo_name;
            auto helo_res = co_await command_impl(helo_cmd);
            if (!helo_res)
                co_return mailxx::fail<void>(std::move(helo_res).error());
            reply helo_rep = std::move(*helo_res);
            if (!helo_rep.is_positive_completion())
                co_return smtp_fail<void>(command_kind::helo, helo_rep, helo_cmd, "ehlo_failed");
            capabilities_.entries.clear();
            capabilities_known_ = false;
            helo_only_ = true;
            server_name_.clear();
            state_ = state::ehlo_done;
            co_return mailxx::ok();
        }

        capabilities_.entries.clear();
        capabilities_known_ = false;
        helo_only_ = false;
        server_name_.clear();
        if (!rep.lines.empty())
        {
            const std::string& first = rep.lines.front();
            const auto space_pos = first.find(' ');
            server_name_ = space_pos == std::string::npos ? first : first.substr(0, space_pos);
        }
        parse_capabilities(rep);
        capabilities_known_ = true;
        helo_only_ = false;
        state_ = state::ehlo_done;
        co_return mailxx::ok();
    }

    awaitable<mailxx::result<void>> start_tls_impl(ssl::context& context, std::string sni)
    {
        if (!has_greeting())
            co_return fail_void(errc::smtp_invalid_state, "STARTTLS requires a greeting.", state_detail("STARTTLS"));
        if (state_ == state::tls || state_ == state::authenticated)
            co_return fail_void(errc::smtp_invalid_state, "STARTTLS is already active.", state_detail("STARTTLS"));
        if (capabilities_known_ && !capabilities_.supports("STARTTLS"))
            co_return fail_void(errc::smtp_bad_reply, "STARTTLS not supported.", command_detail("STARTTLS"));

        auto rep_res = co_await command_impl("STARTTLS");
        if (!rep_res)
            co_return mailxx::fail<void>(std::move(rep_res).error());
        reply rep = std::move(*rep_res);
        if (rep.status != 220)
            co_return smtp_fail<void>(command_kind::starttls, rep, "STARTTLS");

        dialog_type& dlg = dialog();
        const std::size_t max_len = dlg.max_line_length();
        const auto timeout = dlg.timeout();

        mailxx::net::upgradable_stream stream = std::move(dlg.stream());
        auto resolved_sni = resolve_sni(remote_host_, std::move(sni));
        if (!resolved_sni)
            co_return mailxx::fail<void>(std::move(resolved_sni).error());
        active_sni_ = *resolved_sni;
        auto tls_res = co_await stream.start_tls(context, std::move(*resolved_sni), options_.tls);
        if (!tls_res)
        {
            auto err = tls_res.error();
            if (err.detail.empty())
            {
                mailxx::detail::error_detail detail;
                append_peer_detail(detail);
                err.detail = std::move(detail).str();
            }
            co_return mailxx::fail<void>(std::move(err));
        }

        dialog_.emplace(std::move(stream), max_len, timeout);
        dialog_->set_peer(saved_host_, saved_service_);
        configure_trace();
        active_tls_mode_ = net::tls_mode::starttls;
        state_ = state::tls;
        reset_capabilities();
        co_return mailxx::ok();
    }

    awaitable<mailxx::result<void>> authenticate_impl(const std::string& username, const std::string& password, auth_method method)
    {
        {
            auto check = validate_no_crlf_or_nul(username, "username");
            if (!check)
                co_return check;
        }
        {
            auto check = validate_no_crlf_or_nul(password, "password");
            if (!check)
                co_return check;
        }
        if (!has_greeting())
            co_return fail_void(errc::smtp_invalid_state, "Authentication requires a greeting.", state_detail("AUTH"));
        if (!has_helo_or_ehlo())
            co_return fail_void(errc::smtp_invalid_state, "Authentication requires EHLO/HELO.", state_detail("AUTH"));
        if (state_ == state::authenticated)
            co_return fail_void(errc::smtp_invalid_state, "Already authenticated.", state_detail("AUTH"));
        if (!capabilities_known_)
            co_return fail_void(errc::smtp_invalid_state,
                "Server capabilities unknown; call EHLO before AUTH.", state_detail("AUTH"));
        auto tls_policy = enforce_auth_tls_policy();
        if (!tls_policy)
            co_return tls_policy;

        const auto* auth_params = capabilities_.parameters("AUTH");
        if (auth_params == nullptr)
            co_return fail_void(errc::smtp_auth_failed, "AUTH not supported.", command_detail("AUTH"));

        auto resolved_res = resolve_auth_method(method, *auth_params, password);
        if (!resolved_res)
            co_return mailxx::fail<void>(std::move(resolved_res).error());
        const auth_method resolved = *resolved_res;
        switch (resolved)
        {
            case auth_method::auto_detect:
                co_return fail_void(errc::smtp_auth_failed, "AUTH auto-detect resolution failed.", command_detail("AUTH"));
            case auth_method::plain:
                MAILXX_TRY_CO_AWAIT(authenticate_plain_impl(username, password));
                break;
            case auth_method::login:
                MAILXX_TRY_CO_AWAIT(authenticate_login_impl(username, password));
                break;
            case auth_method::xoauth2:
                MAILXX_TRY_CO_AWAIT(authenticate_xoauth2_impl(username, password));
                break;
        }
        state_ = state::authenticated;
        co_return mailxx::ok();
    }

    static submission failed_submission(error_info error)
    {
        submission report;
        report.error = std::move(error);
        return report;
    }

    awaitable<submission> submit_frozen(std::span<const std::byte> bytes, std::size_t announced_size, envelope_ext env)
    {
        auto guard = co_await mutex_.lock();
        if (!guard)
            co_return failed_submission(std::move(guard).error());
        if (bytes.size() != announced_size || bytes.size() < 2)
            co_return failed_submission(make_error(errc::smtp_invalid_state, "Invalid frozen message size."));
        const std::string_view raw(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        if (!raw.ends_with("\r\n") || raw.find('\0') != raw.npos)
            co_return failed_submission(make_error(errc::mime_parse_error, "Frozen MIME must end in CRLF and contain no NUL."));
        co_return co_await submit_impl(nullptr, std::move(env), {}, raw);
    }

    awaitable<submission> submit_impl(const message* msg, envelope_ext env,
        const submission_options& opts, std::string_view frozen = {})
    {
        submission report;
        result_void result;
        try
        {
            result = co_await run_transaction(report, msg, env, opts, frozen);
        }
        catch (const asio::system_error& ex)
        {
            if (ex.code() != asio::error::operation_aborted)
                throw;
            result = fail_void(errc::net_cancelled, "SMTP submission cancelled.", std::string{}, ex.code());
        }
        if (!result)
        {
            auto error = std::move(result).error();
            if (report.state == submission_state::unknown)
            {
                error.detail = "cause=" + std::string(to_string(error.code)) + "\n" + error.detail;
                error.code = errc::smtp_submission_unknown;
                error.message = "SMTP acceptance is unknown. Automatic retry suppressed.";
            }
            report.error = std::move(error);
        }
        co_return report;
    }

    result_void check_envelope(envelope_ext& env, const message* msg) const
    {
        MAILXX_TRY(ensure_data_permitted());
        if (!has_helo_or_ehlo())
            return fail_void(errc::smtp_invalid_state, "Send requires EHLO/HELO.", state_detail("SEND"));
        if (msg)
        {
            if (env.mail_from.empty())
            {
                env.mail_from = msg->sender().address;
                if (env.mail_from.empty())
                {
                    const auto from = msg->from();
                    if (!from.addresses.empty())
                        env.mail_from = from.addresses.front().address;
                }
            }
            if (env.rcpt_to.empty())
                env.rcpt_to = collect_recipients(*msg);
            env.rcpt_to = dedup(env.rcpt_to);
        }
        if (env.mail_from.empty() || env.rcpt_to.empty())
            return fail_void(errc::smtp_invalid_state, "Missing sender or recipients.", command_detail("MAIL FROM"));
        MAILXX_TRY(validate_no_crlf_or_nul(env.mail_from, "mail_from"));
        for (const auto& address : env.rcpt_to)
        {
            if (address.empty())
                return fail_void(errc::smtp_invalid_state, "Empty recipient.", command_detail("RCPT TO"));
            MAILXX_TRY(validate_no_crlf_or_nul(address, "rcpt_to"));
        }
        if (env.dsn.enabled() && !supports_dsn())
            return fail_void(errc::smtp_bad_reply, "DSN requested but not supported by server.", command_detail("MAIL FROM"));
        MAILXX_TRY(validate_no_crlf_or_nul(env.dsn.envid, "dsn.envid"));
        MAILXX_TRY(validate_no_crlf_or_nul(env.dsn.orcpt, "dsn.orcpt"));
        return ok();
    }

    result<std::string> mail_command(const envelope_ext& env, std::size_t size, bool has_8bit) const
    {
        const auto declared = env.size ? env.size : size;
        if (get_size_limit().exceeds(std::max(size, declared)))
            return fail<std::string>(errc::smtp_invalid_state, "Message exceeds server size limit.", command_detail("MAIL FROM"));
        const bool utf8 = env.smtputf8 || contains_utf8(env.mail_from) ||
            std::any_of(env.rcpt_to.begin(), env.rcpt_to.end(), contains_utf8);
        if (utf8 && (!options_.use_smtputf8 || !supports_smtputf8()))
            return fail<std::string>(errc::smtp_bad_reply, "SMTPUTF8 required but not available.", command_detail("MAIL FROM"));
        if (env.body == body_type::bit8 && !supports_8bitmime())
            return fail<std::string>(errc::smtp_bad_reply, "8BITMIME required but not available.", command_detail("MAIL FROM"));

        const detail::mail_extension_flags flags{
            options_.use_size_extension, options_.use_smtputf8, options_.use_8bitmime,
            supports_size(), supports_smtputf8(), supports_8bitmime()
        };
        std::string line = "MAIL FROM: ";
        mailxx::detail::append_angle_addr(line, env.mail_from);
        const bool use_8bit = env.body == body_type::bit8 || (env.body == body_type::auto_detect && has_8bit);
        detail::append_mail_extensions(line, declared, use_8bit, utf8, flags);
        if (env.body == body_type::bit7 && flags.supports_8bitmime && flags.use_8bitmime)
            line += " BODY=7BIT";
        if (env.dsn.ret != dsn_ret::none)
            line += " RET=" + env.dsn.ret_string();
        if (!env.dsn.envid.empty())
            line += " ENVID=" + env.dsn.envid;
        return ok(std::move(line));
    }

    static std::string recipient_command(const std::string& address, const dsn_options& dsn, bool frozen)
    {
        std::string line = "RCPT TO: ";
        mailxx::detail::append_angle_addr(line, address);
        if (dsn.notify != dsn_notify::none)
            line += " NOTIFY=" + dsn.notify_string();
        if (!dsn.orcpt.empty())
            line += " ORCPT=rfc822;" + dsn.orcpt;
        else if (!frozen && dsn.notify != dsn_notify::none)
            line += " ORCPT=rfc822;" + address;
        return line;
    }

    result_void rejected(submission& report, command_kind kind, const reply& rep, std::string_view command) const
    {
        report.server = rep;
        if (rep.is_transient_negative() || rep.is_permanent_negative())
            report.state = submission_state::rejected;
        return smtp_fail<void>(kind, rep, command);
    }

    awaitable<result_void> send_envelope(submission& report, const envelope_ext& env, const std::string& mail,
        const submission_options& opts, bool frozen)
    {
        const bool pipeline = opts.pipelining && supports_pipelining();
        report.recipients.reserve(env.rcpt_to.size());
        for (const auto& address : env.rcpt_to)
            report.recipients.push_back({address, {}});

        if (pipeline)
        {
            arm_smtp_command(mail);
            const std::string_view line(mail);
            MAILXX_TRY_CO_AWAIT(dialog().write_line_view_r(line));
            for (const auto& rcpt : report.recipients)
            {
                const auto cmd = recipient_command(rcpt.address, env.dsn, frozen);
                arm_smtp_command(cmd);
                const std::string_view view(cmd);
                MAILXX_TRY_CO_AWAIT(dialog().write_line_view_r(view));
            }
        }

        // Even a rejected pipelined MAIL has one pending reply per RCPT.
        arm_smtp_command(mail);
        reply sender;
        MAILXX_CO_TRY_ASSIGN(sender, co_await (pipeline ? read_reply_impl(mail) : command_impl(mail)));
        if (sender.status == 421 || (!pipeline && !sender.is_positive_completion()))
            co_return rejected(report, command_kind::mail_from, sender, mail);

        const recipient_result* first_rejected = nullptr;
        bool any_accepted = false;
        for (auto& rcpt : report.recipients)
        {
            const auto cmd = recipient_command(rcpt.address, env.dsn, frozen);
            arm_smtp_command(cmd);
            MAILXX_CO_TRY_ASSIGN(rcpt.server, co_await (pipeline ? read_reply_impl(cmd) : command_impl(cmd)));
            if (rcpt.accepted())
                any_accepted = true;
            else if (!first_rejected)
                first_rejected = &rcpt;
            if (rcpt.server.status == 421 || (!pipeline && !opts.allow_partial && !rcpt.accepted()))
                co_return rejected(report, command_kind::rcpt_to, rcpt.server, cmd);
        }
        if (!sender.is_positive_completion())
            co_return rejected(report, command_kind::mail_from, sender, mail);
        if (first_rejected && (!opts.allow_partial || !any_accepted))
            co_return rejected(report, command_kind::rcpt_to, first_rejected->server,
                recipient_command(first_rejected->address, env.dsn, frozen));
        co_return ok();
    }

    // Mark the point at which a transport failure can no longer prove that
    // the server did not accept the message. Only a final reply resolves it.
    void begin_commit(submission& report)
    {
        data_unresolved_ = true;
        report.state = submission_state::unknown;
    }

    awaitable<result_void> final_reply(submission& report, std::string_view command)
    {
        reply rep;
        MAILXX_CO_TRY_ASSIGN(rep, co_await read_reply_impl(command));
        if (rep.is_positive_completion())
        {
            report.state = submission_state::accepted;
            data_unresolved_ = false;
            if (auto id = queued_id(rep))
                report.queue_id = std::move(*id);
            report.server = std::move(rep);
            co_return ok();
        }
        if (rep.is_transient_negative() || rep.is_permanent_negative())
            data_unresolved_ = false;
        co_return rejected(report, command_kind::data_body, rep, command);
    }

    awaitable<result_void> send_frozen_bdat(submission& report, std::string_view raw)
    {
        while (!raw.empty())
        {
            const auto block = raw.substr(0, frozen_write_block);
            raw.remove_prefix(block.size());
            std::string cmd = "BDAT " + std::to_string(block.size());
            if (raw.empty())
                cmd += " LAST";
            arm_smtp_command(cmd);
            const std::string_view line(cmd);
            MAILXX_TRY_CO_AWAIT(dialog().write_line_view_r(line));
            dialog().timeout(options_.timeouts.get_data_transfer(block.size()));
            if (raw.empty())
                begin_commit(report);
            MAILXX_TRY_CO_AWAIT(dialog().write_raw_view_r(block));
            if (raw.empty())
                co_return co_await final_reply(report, cmd);

            reply rep;
            MAILXX_CO_TRY_ASSIGN(rep, co_await read_reply_impl(cmd));
            if (!rep.is_positive_completion())
                co_return rejected(report, command_kind::data_body, rep, cmd);
        }
        co_return fail_void(errc::smtp_invalid_state, "Empty BDAT payload.");
    }

    awaitable<result_void> send_data(submission& report, mailxx::detail::message_stream* stream,
        std::string_view frozen, const progress_callback_t& progress)
    {
        reply rep;
        MAILXX_CO_TRY_ASSIGN(rep, co_await command_impl("DATA"));
        if (rep.status != 354)
            co_return rejected(report, command_kind::data_cmd, rep, "DATA");

        const auto size = stream ? stream->size() : frozen.size();
        dialog().timeout(options_.timeouts.get_data_transfer(size));
        trace_payload("DATA", size);
        bool at_bol = true;
        bool previous_cr = false;
        std::size_t transferred = 0;
        std::string escaped;
        auto write_block = [&](std::string_view bytes) -> awaitable<result_void> {
            escaped.clear();
            for (const char ch : bytes)
            {
                if (at_bol && ch == '.')
                    escaped.push_back('.');
                escaped.push_back(ch);
                at_bol = previous_cr && ch == '\n';
                previous_cr = ch == '\r';
            }
            const std::string_view view(escaped);
            MAILXX_TRY_CO_AWAIT(dialog().write_raw_view_r(view));
            transferred += bytes.size();
            if (progress)
                progress(progress_info_t{transferred, size, true});
            co_return ok();
        };

        if (stream)
        {
            MAILXX_TRY_CO_AWAIT(stream->write_to(write_block));
        }
        else
        {
            while (!frozen.empty())
            {
                auto block = frozen.substr(0, frozen_write_block);
                MAILXX_TRY_CO_AWAIT(write_block(block));
                frozen.remove_prefix(block.size());
            }
        }
        const std::string_view terminator = at_bol ? ".\r\n" : "\r\n.\r\n";
        begin_commit(report);
        MAILXX_TRY_CO_AWAIT(dialog().write_raw_view_r(terminator));
        co_return co_await final_reply(report, "DATA");
    }

    awaitable<result_void> run_transaction(submission& report, const message* msg, envelope_ext& env,
        const submission_options& opts, std::string_view frozen)
    {
        MAILXX_CO_TRY_VOID(check_envelope(env, msg));
        mailxx::detail::message_stream stream;
        if (msg)
            MAILXX_TRY_CO_AWAIT(stream.prepare(*msg));
        std::string mail;
        MAILXX_CO_TRY_ASSIGN(mail, mail_command(env, msg ? stream.size() : frozen.size(),
            msg ? stream.has_8bit() : contains_8bit(frozen)));
        // Discard a session with outstanding replies or an unfinished body.
        // This also covers cancellation and exceptions in a progress callback.
        struct transaction_guard
        {
            client& owner;
            const submission& report;
            ~transaction_guard()
            {
                if (report.server.status == 421 ||
                    (report.state != submission_state::accepted && report.state != submission_state::rejected))
                    owner.disconnect();
            }
        } guard{*this, report};
        MAILXX_TRY_CO_AWAIT(send_envelope(report, env, mail, opts, !msg));
        if (!msg && supports_chunking())
            co_return co_await send_frozen_bdat(report, frozen);
        co_return co_await send_data(report, msg ? &stream : nullptr, frozen, opts.progress);
    }

    void arm_smtp_command(std::string_view line)
    {
        if (options_.timeout)
            options_.timeouts.default_timeout = *options_.timeout;
        if (!dialog_)
            return;
        auto starts = [&](std::string_view prefix)
        {
            return line.size() >= prefix.size() && line.substr(0, prefix.size()) == prefix;
        };
        if (starts("MAIL FROM"))
            dialog_->timeout(options_.timeouts.get_mail_from());
        else if (starts("RCPT TO"))
            dialog_->timeout(options_.timeouts.get_rcpt_to());
        else if (line == "DATA" || starts("BDAT"))
            dialog_->timeout(options_.timeouts.get_data_cmd());
        else if (starts("AUTH"))
            dialog_->timeout(options_.timeouts.get_auth());
        else if (line == "STARTTLS")
            dialog_->timeout(options_.timeouts.get_starttls());
        else if (starts("EHLO") || starts("HELO"))
            dialog_->timeout(options_.timeouts.get_ehlo());
        else if (line == "QUIT")
            dialog_->timeout(options_.timeouts.get_quit());
        else
            dialog_->timeout(options_.timeouts.get_command());
    }

    awaitable<mailxx::result<reply>> command_impl(std::string_view line)
    {
        arm_smtp_command(line);
        if (line == "DATA" || line.starts_with("BDAT"))
        {
            auto gate = ensure_data_permitted();
            if (!gate)
                co_return mailxx::fail<reply>(std::move(gate).error());
        }
        std::string command(line);
        mailxx::detail::secret_guard wipe_command(&command);
        std::string payload = command;
        mailxx::detail::secret_guard wipe_payload(&payload);
        std::string_view payload_view(payload);
        MAILXX_TRY_CO_AWAIT(dialog().write_line_view_r(payload_view));
        co_return co_await read_reply_impl(command);
    }

    awaitable<mailxx::result<reply>> read_reply_impl(std::string_view command)
    {
        reply rep;

        while (true)
        {
            auto line_res = co_await dialog().read_line_r();
            if (!line_res)
                co_return mailxx::fail<reply>(std::move(line_res).error());
            std::string line = std::move(*line_res);
            if (line.size() < 3)
                co_return fail<reply>(errc::smtp_bad_reply,
                    "Parsing server failure.", parse_error_detail(command, line));

            if (!std::isdigit(static_cast<unsigned char>(line[0])) ||
                !std::isdigit(static_cast<unsigned char>(line[1])) ||
                !std::isdigit(static_cast<unsigned char>(line[2])))
                co_return fail<reply>(errc::smtp_bad_reply,
                    "Parsing server failure.", parse_error_detail(command, line));

            const int code = (line[0] - '0') * 100 + (line[1] - '0') * 10 + (line[2] - '0');

            bool last = true;
            if (line.size() >= 4)
            {
                if (line[3] == '-')
                    last = false;
                else if (line[3] != ' ')
                    co_return fail<reply>(errc::smtp_bad_reply,
                        "Parsing server failure.", parse_error_detail(command, line));
            }

            std::string text;
            if (line.size() > 4)
                text = line.substr(4);

            if (rep.status == 0)
                rep.status = code;
            else if (rep.status != code)
                co_return fail<reply>(errc::smtp_bad_reply,
                    "Parsing server failure.", parse_error_detail(command, line));

            rep.lines.push_back(std::move(text));

            if (last)
                break;
        }

        co_return rep;
    }

    awaitable<mailxx::result<void>> authenticate_plain_impl(const std::string& username, const std::string& password)
    {
        std::string auth;
        auth.reserve(username.size() + password.size() + 2);
        auth.push_back('\0');
        auth += username;
        auth.push_back('\0');
        auth += password;

        const auto policy = static_cast<std::string::size_type>(mailxx::codec::line_len_policy_t::NONE);
        mailxx::base64 b64(policy, policy);
        auto encoded_res = b64.encode(std::string_view(auth));
        if (!encoded_res)
            co_return fail_void(errc::smtp_auth_failed,
                "AUTH PLAIN encoding failure.", format_codec_error(encoded_res.error()));
        std::string encoded = std::move(*encoded_res);

        auto rep_res = co_await command_impl("AUTH PLAIN " + encoded);
        if (!rep_res)
            co_return mailxx::fail<void>(std::move(rep_res).error());
        reply rep = std::move(*rep_res);
        if (rep.status == 334)
        {
            rep_res = co_await command_impl(encoded);
            if (!rep_res)
                co_return mailxx::fail<void>(std::move(rep_res).error());
            rep = std::move(*rep_res);
        }

        if (!rep.is_positive_completion())
            co_return smtp_fail<void>(command_kind::auth, rep, "AUTH PLAIN");
        co_return mailxx::ok();
    }

    awaitable<mailxx::result<void>> authenticate_login_impl(const std::string& username, const std::string& password)
    {
        auto rep_res = co_await command_impl("AUTH LOGIN");
        if (!rep_res)
            co_return mailxx::fail<void>(std::move(rep_res).error());
        reply rep = std::move(*rep_res);
        if (rep.status != 334)
            co_return smtp_fail<void>(command_kind::auth, rep, "AUTH LOGIN");

        const auto policy = static_cast<std::string::size_type>(mailxx::codec::line_len_policy_t::NONE);
        mailxx::base64 b64(policy, policy);
        auto encoded_user_res = b64.encode(std::string_view(username));
        if (!encoded_user_res)
            co_return fail_void(errc::smtp_auth_failed,
                "AUTH LOGIN username encoding failure.", format_codec_error(encoded_user_res.error()));
        auto encoded_pass_res = b64.encode(std::string_view(password));
        if (!encoded_pass_res)
            co_return fail_void(errc::smtp_auth_failed,
                "AUTH LOGIN password encoding failure.", format_codec_error(encoded_pass_res.error()));
        std::string encoded_user = std::move(*encoded_user_res);
        std::string encoded_pass = std::move(*encoded_pass_res);

        rep_res = co_await command_impl(encoded_user);
        if (!rep_res)
            co_return mailxx::fail<void>(std::move(rep_res).error());
        rep = std::move(*rep_res);
        if (rep.status != 334)
            co_return smtp_fail<void>(command_kind::auth, rep, "AUTH LOGIN");

        rep_res = co_await command_impl(encoded_pass);
        if (!rep_res)
            co_return mailxx::fail<void>(std::move(rep_res).error());
        rep = std::move(*rep_res);
        if (!rep.is_positive_completion())
            co_return smtp_fail<void>(command_kind::auth, rep, "AUTH LOGIN");
        co_return mailxx::ok();
    }

    awaitable<mailxx::result<void>> authenticate_xoauth2_impl(const std::string& username, const std::string& access_token)
    {
        {
            auto check = validate_no_crlf_or_nul(username, "username");
            if (!check)
                co_return check;
        }
        {
            auto check = validate_no_crlf_or_nul(access_token, "access_token");
            if (!check)
                co_return check;
        }
        auto encoded_res = sasl::encode_xoauth2(username, access_token);
        if (!encoded_res)
            co_return fail_void(errc::smtp_auth_failed,
                "AUTH XOAUTH2 encoding failure.", format_codec_error(encoded_res.error()));
        std::string encoded = std::move(*encoded_res);

        auto rep_res = co_await command_impl("AUTH XOAUTH2 " + encoded);
        if (!rep_res)
            co_return mailxx::fail<void>(std::move(rep_res).error());
        reply rep = std::move(*rep_res);

        // Handle continuation response (server wants more data or is sending error details)
        if (rep.status == 334)
        {
            // Send empty response to get the actual error
            rep_res = co_await command_impl("");
            if (!rep_res)
                co_return mailxx::fail<void>(std::move(rep_res).error());
            rep = std::move(*rep_res);
        }

        if (!rep.is_positive_completion())
            co_return smtp_fail<void>(command_kind::auth, rep, "AUTH XOAUTH2");
        co_return mailxx::ok();
    }

    static std::string format_codec_error(const error_info& err)
    {
        if (err.detail.empty())
            return err.message;
        std::string detail = err.message;
        detail += ": ";
        detail += err.detail;
        return detail;
    }

    static std::string default_hostname()
    {
        mailxx::asio::error_code ec;
        std::string name = ip::host_name(ec);
        if (ec || name.empty())
            return "localhost";
        return name;
    }

    void parse_capabilities(const reply& rep)
    {
        capabilities_.entries.clear();
        if (rep.lines.empty())
            return;

        std::size_t start = 0;
        if (rep.lines.size() > 1)
        {
            const std::string& first = rep.lines.front();
            if (first.find(' ') == std::string::npos)
                start = 1;
        }

        for (std::size_t i = start; i < rep.lines.size(); ++i)
        {
            const std::string& line = rep.lines[i];
            if (line.empty())
                continue;

            const auto space_pos = line.find(' ');
            const std::string key = to_upper_ascii(space_pos == std::string::npos ?
                std::string_view(line) : std::string_view(line.data(), space_pos));

            std::vector<std::string> params;
            if (space_pos != std::string::npos && space_pos + 1 < line.size())
            {
                std::string_view rest(line.data() + space_pos + 1, line.size() - space_pos - 1);
                std::string current;
                for (char ch : rest)
                {
                    if (ch == ' ')
                    {
                        if (!current.empty())
                        {
                            params.push_back(current);
                            current.clear();
                        }
                        continue;
                    }
                    current.push_back(ch);
                }
                if (!current.empty())
                    params.push_back(current);
            }

            auto& slot = capabilities_.entries[key];
            slot.insert(slot.end(), params.begin(), params.end());
        }
    }

    static std::vector<std::string> collect_recipients(const mailxx::message& msg)
    {
        std::vector<std::string> recipients;
        append_mailboxes(recipients, msg.recipients());
        append_mailboxes(recipients, msg.cc_recipients());
        append_mailboxes(recipients, msg.bcc_recipients());
        return recipients;
    }

    static void append_mailboxes(std::vector<std::string>& out, const mailxx::mailboxes& boxes)
    {
        for (const auto& addr : boxes.addresses)
        {
            if (!addr.address.empty())
                out.push_back(addr.address);
        }
        for (const auto& group : boxes.groups)
        {
            for (const auto& member : group.members)
            {
                if (!member.address.empty())
                    out.push_back(member.address);
            }
        }
    }

    static std::vector<std::string> dedup(const std::vector<std::string>& addresses)
    {
        std::vector<std::string> out;
        std::unordered_set<std::string> seen;

        for (const auto& addr : addresses)
        {
            if (addr.empty())
                continue;
            std::string key = to_lower_ascii(addr);
            if (seen.insert(key).second)
                out.push_back(addr);
        }

        return out;
    }

    static std::string to_lower_ascii(std::string_view input)
    {
        std::string out;
        out.reserve(input.size());
        for (char ch : input)
        {
            if (ch >= 'A' && ch <= 'Z')
                out.push_back(static_cast<char>(ch + ('a' - 'A')));
            else
                out.push_back(ch);
        }
        return out;
    }

    static std::string to_upper_ascii(std::string_view input)
    {
        std::string out;
        out.reserve(input.size());
        for (char ch : input)
        {
            if (ch >= 'a' && ch <= 'z')
                out.push_back(static_cast<char>(ch - ('a' - 'A')));
            else
                out.push_back(ch);
        }
        return out;
    }

    /**
     * Check if string contains any 8-bit (non-ASCII) characters.
     */
    static bool contains_8bit(std::string_view data) noexcept
    {
        for (unsigned char ch : data)
        {
            if (ch > 127)
                return true;
        }
        return false;
    }

    /**
     * Check if string contains UTF-8 multi-byte sequences.
     * Used to detect if SMTPUTF8 extension is needed.
     */
    static bool contains_utf8(std::string_view data) noexcept
    {
        for (std::size_t i = 0; i < data.size(); ++i)
        {
            unsigned char ch = static_cast<unsigned char>(data[i]);
            if (ch > 127)
            {
                // Check for valid UTF-8 lead byte
                if ((ch & 0xE0) == 0xC0 ||  // 2-byte
                    (ch & 0xF0) == 0xE0 ||  // 3-byte
                    (ch & 0xF8) == 0xF0)    // 4-byte
                {
                    return true;
                }
            }
        }
        return false;
    }

    static bool auth_mechanism_supported(const std::vector<std::string>& params, std::string_view mechanism)
    {
        const std::string key = to_upper_ascii(mechanism);
        for (const auto& param : params)
        {
            if (to_upper_ascii(param) == key)
                return true;
        }
        return false;
    }

    mailxx::result<auth_method> resolve_auth_method(
        auth_method method,
        const std::vector<std::string>& params,
        std::string_view secret)
    {
        const bool has_xoauth2 = auth_mechanism_supported(params, "XOAUTH2");
        const bool has_plain = auth_mechanism_supported(params, "PLAIN");
        const bool has_login = auth_mechanism_supported(params, "LOGIN");
        auto auth_detail = [&]()
        {
            std::string detail = command_detail("AUTH");
            if (!params.empty())
            {
                if (!detail.empty())
                    detail += "\n";
                detail += "mechanisms: ";
                for (std::size_t i = 0; i < params.size(); ++i)
                {
                    if (i > 0)
                        detail.push_back(' ');
                    detail += params[i];
                }
            }
            return detail;
        };

        if (method == auth_method::auto_detect)
        {
            if (!secret.empty() && has_xoauth2)
                return mailxx::ok(auth_method::xoauth2);
            if (has_plain)
                return mailxx::ok(auth_method::plain);
            if (has_login)
                return mailxx::ok(auth_method::login);
            return mailxx::fail<auth_method>(errc::smtp_auth_failed,
                "No supported AUTH mechanisms advertised.", auth_detail());
        }

        if (method == auth_method::plain && !has_plain)
            return mailxx::fail<auth_method>(errc::smtp_auth_failed,
                "AUTH PLAIN not advertised by the server.", auth_detail());
        if (method == auth_method::login && !has_login)
            return mailxx::fail<auth_method>(errc::smtp_auth_failed,
                "AUTH LOGIN not advertised by the server.", auth_detail());
        if (method == auth_method::xoauth2 && !has_xoauth2)
            return mailxx::fail<auth_method>(errc::smtp_auth_failed,
                "AUTH XOAUTH2 not advertised by the server.", auth_detail());
        return mailxx::ok(method);
    }

    mailxx::result<void> enforce_auth_tls_policy()
    {
        if (dialog().stream().is_tls() || !options_.require_tls_for_auth)
            return mailxx::ok();
        if (options_.allow_cleartext_auth)
        {
            MAILXX_WARN("AUTH without TLS allowed by configuration.");
            return mailxx::ok();
        }
        mailxx::detail::error_detail detail;
        detail.add("policy", "require_tls_for_auth");
        append_peer_detail(detail);
        return mailxx::fail<void>(errc::smtp_invalid_state,
            "TLS required for authentication; call start_tls() or use tls_mode::implicit",
            detail.str());
    }

    executor_type executor_;
    options options_;
    mailxx::detail::async_mutex mutex_;
    std::optional<dialog_type> dialog_;
    std::string remote_host_;
    std::string server_name_;
    net::tls_mode active_tls_mode_ = net::tls_mode::none;
    std::string active_sni_;
    std::string saved_host_;      ///< For auto-reconnection
    std::string saved_service_;   ///< For auto-reconnection
    capabilities capabilities_;
    state state_{state::disconnected};
    bool helo_only_{false};
    bool capabilities_known_{false};
    bool data_unresolved_{false};
    static constexpr std::size_t frozen_write_block = 8192;
    reconnection_policy reconnection_policy_;  ///< Auto-reconnection configuration
};

} // namespace mailxx::smtp
