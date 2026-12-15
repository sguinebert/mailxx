/*

imap/client.hpp
---------------

Copyright (C) 2025, Sylvain Guinebert (github.com/sguinebert).

Distributed under the MIT license, see the accompanying file LICENSE or
copy at https://opensource.org/licenses/MIT.

*/


#pragma once

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_set>
#include <utility>
#include <array>

#include <mailxx/detail/asio_decl.hpp>
#include <mailxx/detail/asio_error.hpp>
#include <mailxx/detail/append.hpp>
#include <mailxx/detail/auth_policy.hpp>
#include <mailxx/detail/async_mutex.hpp>
#include <mailxx/detail/log.hpp>
#include <mailxx/detail/oauth2_retry.hpp>
#include <mailxx/detail/redact.hpp>
#include <mailxx/detail/result.hpp>
#include <mailxx/detail/sasl.hpp>
#include <mailxx/detail/sanitize.hpp>
#include <mailxx/detail/secure_clear.hpp>
#include <mailxx/detail/message_stream.hpp>
#include <mailxx/oauth2/token_source.hpp>
#include <mailxx/imap/error_mapping.hpp>
#include <mailxx/imap/fetch_tree.hpp>
#include <mailxx/imap/folder_status.hpp>
#include <mailxx/imap/mailbox_name.hpp>
#include <mailxx/imap/sync_parse.hpp>
#include <mailxx/imap/synchronize.hpp>
#include <mailxx/imap/types.hpp>
#include <mailxx/mime/message.hpp>
#include <mailxx/net/dialog.hpp>
#include <mailxx/net/loopback.hpp>
#include <mailxx/net/connect.hpp>
#include <mailxx/net/tls_mode.hpp>
#include <mailxx/net/upgradable_stream.hpp>

namespace mailxx::imap
{

using mailxx::asio::any_io_executor;
using mailxx::asio::awaitable;
using mailxx::asio::io_context;
using mailxx::asio::use_awaitable;
using mailxx::asio::async_connect;
using mailxx::asio::tcp;
using mailxx::asio::buffer;
using mailxx::result;
using mailxx::result_void;
namespace ssl = mailxx::asio::ssl;

class client
{
public:
    using executor_type = any_io_executor;
    using dialog_type = mailxx::net::dialog<mailxx::net::upgradable_stream>;

    class idle_session
    {
    public:
        idle_session() = default;
        idle_session(const idle_session&) = delete;
        idle_session& operator=(const idle_session&) = delete;

        idle_session(idle_session&& other) noexcept
            : owner_(other.owner_),
              lock_(std::move(other.lock_)),
              tag_(std::move(other.tag_)),
              active_(other.active_)
        {
            other.owner_ = nullptr;
            other.active_ = false;
            other.tag_.clear();
        }

        idle_session& operator=(idle_session&& other) noexcept
        {
            if (this != &other)
            {
                owner_ = other.owner_;
                lock_ = std::move(other.lock_);
                tag_ = std::move(other.tag_);
                active_ = other.active_;
                other.owner_ = nullptr;
                other.active_ = false;
                other.tag_.clear();
            }
            return *this;
        }

        ~idle_session() = default;

        awaitable<result<std::string>> idle_read()
        {
            if (!active_ || owner_ == nullptr)
                co_return mailxx::fail<std::string>(
                    mailxx::errc::imap_invalid_state,
                    "IDLE is not active.",
                    mailxx::imap::make_imap_detail({}, "IDLE", {}, 0, 0));

            dialog_type* dlg = nullptr;
            MAILXX_CO_TRY_ASSIGN(dlg, owner_->dialog_ptr());
            std::string line;
            MAILXX_CO_TRY_ASSIGN(line, co_await dlg->read_line_r());
            co_return mailxx::ok(std::move(line));
        }

        awaitable<result<idle_event>> idle_read_event()
        {
            std::string line;
            MAILXX_CO_TRY_ASSIGN(line, co_await idle_read());
            co_return mailxx::ok(parse_idle_event(line));
        }

        awaitable<result<response>> idle_stop()
        {
            if (!active_ || owner_ == nullptr)
                co_return mailxx::fail<response>(
                    mailxx::errc::imap_invalid_state,
                    "IDLE is not active.",
                    mailxx::imap::make_imap_detail({}, "IDLE", {}, 0, 0));

            client* owner = owner_;
            dialog_type* dlg = nullptr;
            MAILXX_CO_TRY_ASSIGN(dlg, owner_->dialog_ptr());
            std::string done = "DONE";
            std::string_view done_view(done);
            MAILXX_TRY_CO_AWAIT(dlg->write_line_view_r(done_view));

            response resp;
            resp.tag = tag_;

            while (true)
            {
                std::string line;
                MAILXX_CO_TRY_ASSIGN(line, co_await dlg->read_line_r());
                client::handle_line(resp, line, tag_);
                MAILXX_TRY_CO_AWAIT(owner_->read_literal_if_present(*dlg, resp, line, tag_, "DONE"));

                if (client::is_tagged_line(line, tag_))
                    break;
            }

            active_ = false;
            owner_ = nullptr;
            lock_ = mailxx::detail::async_mutex::scoped_lock();
            co_return owner->finalize_response(std::move(resp), "DONE");
        }

    private:
        friend class client;

        idle_session(client* owner,
            mailxx::detail::async_mutex::scoped_lock lock,
            std::string tag,
            bool active)
            : owner_(owner),
              lock_(std::move(lock)),
              tag_(std::move(tag)),
              active_(active)
        {
        }

        client* owner_{nullptr};
        mailxx::detail::async_mutex::scoped_lock lock_;
        std::string tag_;
        bool active_{false};
    };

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

    [[nodiscard]] std::optional<std::array<std::uint8_t, 32>> peer_certificate_sha256() const
    {
        if (!dialog_.has_value())
            return std::nullopt;
        return dialog_->stream().peer_certificate_sha256();
    }

    // LOGIN and AUTHENTICATE do not keep the secret after they return.
    // Reconnection has to receive the credentials again. The pool still calls this.
    void clear_secrets() {}

    awaitable<result_void> connect(const std::string& host, unsigned short port)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await connect_impl(host, std::to_string(port), mailxx::net::tls_mode::none, nullptr, {});
    }

    awaitable<result_void> connect(const std::string& host, const std::string& service)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await connect_impl(host, service, mailxx::net::tls_mode::none, nullptr, {});
    }

    awaitable<result_void> connect(const std::string& host, unsigned short port, mailxx::net::tls_mode mode,
        ssl::context* tls_ctx = nullptr, std::string sni = {})
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await connect_impl(host, std::to_string(port), mode, tls_ctx, std::move(sni));
    }

    awaitable<result_void> connect(const std::string& host, const std::string& service, mailxx::net::tls_mode mode,
        ssl::context* tls_ctx = nullptr, std::string sni = {})
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await connect_impl(host, service, mode, tls_ctx, std::move(sni));
    }

    awaitable<result<response>> read_greeting()
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await read_greeting_impl();
    }

    awaitable<result<response>> command(std::string_view cmd)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await command_impl(cmd);
    }

    awaitable<result<response>> capability()
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await capability_impl();
    }

    awaitable<result<response>> login(std::string_view username, std::string_view password)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await login_impl(username, password);
    }

    awaitable<result<response>> authenticate(credentials cred, auth_method method)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await authenticate_impl(std::move(cred), method);
    }

    awaitable<result<response>> authenticate(credentials cred, mailxx::oauth2::token_source& source)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        std::string username = std::move(cred.username);
        auto auth = [&](const std::string& token) -> awaitable<result<response>>
        {
            credentials refresh_cred{username, token};
            co_return co_await authenticate_impl(std::move(refresh_cred), auth_method::xoauth2);
        };
        auto should_retry = [](const error_info& err)
        {
            return err.code == errc::imap_tagged_no;
        };
        co_return co_await mailxx::detail::oauth2_auth_with_retry(source, auth, should_retry);
    }

    awaitable<result<response>> logout()
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await command_impl("LOGOUT");
    }

    awaitable<result<response>> noop()
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await command_impl("NOOP");
    }

    awaitable<result<response>> append(std::string_view mailbox, const mailxx::message& msg,
        std::string_view flags = {}, std::string_view date_time = {})
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        mailxx::detail::message_stream stream;
        MAILXX_TRY_CO_AWAIT(stream.prepare(msg));
        co_return co_await append_literal_impl(mailbox, {}, flags, date_time, &stream);
    }

    awaitable<result<response>> append_streaming(std::string_view mailbox, const mailxx::message& msg,
        std::string_view flags = {}, std::string_view date_time = {})
    {
        co_return co_await append(mailbox, msg, flags, date_time);
    }

    awaitable<result<response>> append_raw(std::string_view mailbox, std::string_view data,
        std::string_view flags = {}, std::string_view date_time = {})
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await append_literal_impl(mailbox, data, flags, date_time, nullptr);
    }

    awaitable<result<std::pair<response, std::vector<mailbox_folder>>>> list(
        std::string_view reference, std::string_view pattern)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(reference, "reference"));
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(pattern, "pattern"));

        std::string ref;
        MAILXX_CO_TRY_ASSIGN(ref, quoted_mailbox(reference));
        std::string pat;
        MAILXX_CO_TRY_ASSIGN(pat, quoted_mailbox(pattern));

        std::string cmd;
        mailxx::detail::append_sv(cmd, "LIST");
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, ref);
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, pat);

        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await command_impl(cmd));
        std::vector<mailbox_folder> folders;
        folders.reserve(resp.untagged_lines.size());
        for (const auto& line : resp.untagged_lines)
        {
            mailbox_folder folder;
            if (!parse_list_line(line, folder))
                continue;
            std::string decoded;
            MAILXX_CO_TRY_ASSIGN(decoded, decode_mailbox_name(folder.name, name_encoding()));
            folder.name = std::move(decoded);
            folders.push_back(std::move(folder));
        }

        co_return mailxx::ok(std::make_pair(std::move(resp), std::move(folders)));
    }

    awaitable<result<std::pair<response, mailbox_stat>>> select(std::string_view mailbox)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        std::string box;
        MAILXX_CO_TRY_ASSIGN(box, quoted_mailbox(mailbox));
        std::string cmd;
        mailxx::detail::append_sv(cmd, "SELECT");
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, box);

        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await command_impl(cmd));
        mailbox_stat stat;
        for (const auto& line : resp.untagged_lines)
            parse_mailbox_stat(line, stat);
        note_vanished(resp, stat);
        stat.highest_modseq = highest_modseq_;
        co_return mailxx::ok(std::make_pair(std::move(resp), stat));
    }

    awaitable<result<std::pair<response, mailbox_stat>>> select_qresync(std::string_view mailbox,
        std::uint32_t uid_validity, std::uint64_t modseq)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        if (!qresync_enabled_)
        {
            co_return mailxx::fail<std::pair<response, mailbox_stat>>(
                mailxx::errc::imap_invalid_state,
                "QRESYNC is not enabled.");
        }
        std::string box;
        MAILXX_CO_TRY_ASSIGN(box, quoted_mailbox(mailbox));
        std::string cmd;
        mailxx::detail::append_sv(cmd, "SELECT");
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, box);
        mailxx::detail::append_sv(cmd, " (QRESYNC (");
        mailxx::detail::append_uint(cmd, uid_validity);
        mailxx::detail::append_char(cmd, ' ');
        mailxx::detail::append_uint(cmd, modseq);
        mailxx::detail::append_sv(cmd, "))");
        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await command_impl(cmd));
        mailbox_stat stat;
        for (const auto& line : resp.untagged_lines)
            parse_mailbox_stat(line, stat);
        note_vanished(resp, stat);
        stat.highest_modseq = highest_modseq_;
        co_return mailxx::ok(std::make_pair(std::move(resp), stat));
    }

    awaitable<result<std::pair<response, mailbox_stat>>> examine(std::string_view mailbox)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        std::string box;
        MAILXX_CO_TRY_ASSIGN(box, quoted_mailbox(mailbox));
        std::string cmd;
        mailxx::detail::append_sv(cmd, "EXAMINE");
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, box);

        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await command_impl(cmd));
        mailbox_stat stat;
        for (const auto& line : resp.untagged_lines)
            parse_mailbox_stat(line, stat);
        note_vanished(resp, stat);
        stat.highest_modseq = highest_modseq_;
        co_return mailxx::ok(std::make_pair(std::move(resp), stat));
    }

    /// Read-only metadata sync. Keep the old checkpoint until all changes
    /// have been applied. No message bodies are fetched or marked as seen.
    awaitable<result<mailbox_changes>> synchronize(std::string mailbox, mailbox_checkpoint previous = {})
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        std::string box;
        MAILXX_CO_TRY_ASSIGN(box, quoted_mailbox(mailbox));
        const auto limit = options_.max_search_results;
        const bool resume = qresync_enabled_ && previous.uid_validity && previous.highest_modseq.value_or(0) &&
            previous.flags_by_uid.size() <= limit && detail::same_mailbox(mailbox, previous.mailbox);
        std::string cmd = "EXAMINE " + box;
        if (resume)
            cmd += " (QRESYNC (" + std::to_string(previous.uid_validity) + " " +
                std::to_string(*previous.highest_modseq) + "))";
        response selected;
        MAILXX_CO_TRY_ASSIGN(selected, co_await command_impl(cmd, limit));
        std::optional<std::uint32_t> count;
        for (const auto& line : selected.untagged_lines)
        {
            std::uint32_t value = 0;
            if (parse_exists(line, value))
                count = value;
        }
        if (selected.st != status::ok || !uid_validity_.value_or(0) || !count)
            co_return fail<mailbox_changes>(errc::imap_parse_error, "Missing mailbox UIDVALIDITY or EXISTS.");
        if (*count > limit)
            co_return fail<mailbox_changes>(errc::imap_parse_error, "Mailbox exceeds max_search_results.");

        mailbox_checkpoint current{std::move(mailbox), *uid_validity_, highest_modseq_, {}};
        if (resume && previous.uid_validity == current.uid_validity &&
            current.highest_modseq >= previous.highest_modseq)
        {
            current.flags_by_uid = previous.flags_by_uid;
            if (detail::apply_updates(current, selected, *count, true, limit))
                co_return ok(detail::compare_checkpoints(previous, std::move(current), true));
            current.flags_by_uid.clear();
        }
        if (*count)
        {
            response fetched;
            MAILXX_CO_TRY_ASSIGN(fetched, co_await command_impl("UID FETCH 1:* (UID FLAGS)", limit));
            if (!detail::apply_updates(current, fetched, *count, false, limit))
                co_return fail<mailbox_changes>(errc::imap_parse_error, "Incomplete or inconsistent UID and flag snapshot.");
        }
        co_return ok(detail::compare_checkpoints(previous, std::move(current), false));
    }

    awaitable<result<std::pair<response, std::vector<std::uint32_t>>>> search(
        std::string_view criteria, bool uid = false)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(criteria, "criteria"));

        std::string cmd;
        if (uid)
            mailxx::detail::append_sv(cmd, "UID SEARCH");
        else
            mailxx::detail::append_sv(cmd, "SEARCH");
        if (!criteria.empty())
        {
            mailxx::detail::append_space(cmd);
            mailxx::detail::append_sv(cmd, criteria);
        }

        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await command_impl(cmd));
        std::vector<std::uint32_t> ids;
        for (const auto& line : resp.untagged_lines)
        {
            auto parsed = parse_search_ids(line);
            if (!parsed.empty())
                ids.insert(ids.end(), parsed.begin(), parsed.end());
        }

        co_return mailxx::ok(std::make_pair(std::move(resp), std::move(ids)));
    }

    awaitable<result<std::vector<std::uint32_t>>> uid_search(std::string_view criteria)
    {
        co_return co_await uid_search(criteria, options_.max_search_results);
    }

    awaitable<result<std::vector<std::uint32_t>>> uid_search(std::string_view criteria, std::size_t max_results)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(criteria, "criteria"));

        std::string cmd;
        mailxx::detail::append_sv(cmd, "UID SEARCH");
        if (!criteria.empty())
        {
            mailxx::detail::append_space(cmd);
            mailxx::detail::append_sv(cmd, criteria);
        }

        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await command_impl(cmd));
        std::vector<std::uint32_t> ids;
        ids.reserve(max_results);
        std::unordered_set<std::uint32_t> seen;
        seen.reserve(max_results);
        for (const auto& line : resp.untagged_lines)
        {
            const auto parsed = parse_search_ids(line);
            for (const std::uint32_t id : parsed)
            {
                if (ids.size() >= max_results)
                {
                    co_return mailxx::fail<std::vector<std::uint32_t>>(
                        mailxx::errc::imap_parse_error,
                        "IMAP UID search exceeds the caller maximum.");
                }
                if (!seen.insert(id).second)
                {
                    co_return mailxx::fail<std::vector<std::uint32_t>>(
                        mailxx::errc::imap_parse_error,
                        "IMAP UID search returned a duplicate.");
                }
                ids.push_back(id);
            }
        }
        co_return mailxx::ok(std::move(ids));
    }

    awaitable<result<mailxx::message>> uid_fetch_rfc822(std::uint32_t uid)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        std::string cmd;
        mailxx::detail::append_sv(cmd, "UID FETCH");
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_uint(cmd, uid);
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, "(RFC822)");

        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await command_impl(cmd));
        std::string raw = select_fetch_literal(resp, "RFC822");
        mailxx::message msg;
        MAILXX_CO_TRY_VOID(msg.parse(raw));
        co_return mailxx::ok(std::move(msg));
    }

    awaitable<result<std::string>> uid_fetch_body(std::uint32_t uid, std::string_view section)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(section, "section"));

        std::string cmd;
        mailxx::detail::append_sv(cmd, "UID FETCH");
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_uint(cmd, uid);
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_char(cmd, '(');
        mailxx::detail::append_sv(cmd, section);
        mailxx::detail::append_char(cmd, ')');

        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await command_impl(cmd));
        co_return mailxx::ok(select_fetch_literal(resp, "BODY["));
    }

    awaitable<result<std::string>> uid_fetch_body(std::uint32_t uid, std::string_view section,
        body_span portion, std::size_t ceiling)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(section, "section"));
        if (section.find(']') != std::string_view::npos || section.find('<') != std::string_view::npos)
        {
            co_return mailxx::fail<std::string>(
                mailxx::errc::imap_invalid_state,
                "IMAP section is not a single body part.");
        }
        if (portion.length > ceiling || portion.length > options_.max_literal_size)
        {
            co_return mailxx::fail<std::string>(
                mailxx::errc::imap_invalid_state,
                "IMAP portion exceeds the caller ceiling.");
        }

        literal_guard_ = literal_expectation{static_cast<std::size_t>(portion.length), ceiling};
        struct guard_reset
        {
            client* self = nullptr;
            ~guard_reset()
            {
                if (self != nullptr)
                    self->literal_guard_.reset();
            }
        } reset{this};

        std::string cmd;
        mailxx::detail::append_sv(cmd, "UID FETCH");
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_uint(cmd, uid);
        mailxx::detail::append_sv(cmd, " (BODY.PEEK[");
        mailxx::detail::append_sv(cmd, section);
        mailxx::detail::append_sv(cmd, "]<");
        mailxx::detail::append_uint(cmd, portion.offset);
        mailxx::detail::append_char(cmd, '.');
        mailxx::detail::append_uint(cmd, portion.length);
        mailxx::detail::append_sv(cmd, ">)");

        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await command_impl(cmd));
        if (resp.literals.size() != 1 || resp.literals.front().size() != portion.length)
        {
            co_return mailxx::fail<std::string>(
                mailxx::errc::imap_parse_error,
                "IMAP literal length differs from the requested portion.");
        }
        std::string body = std::move(resp.literals.front());
        co_return mailxx::ok(std::move(body));
    }

    awaitable<result<flags_and_body>> uid_fetch_flags_and_body(std::uint32_t uid, std::string_view section,
        body_span portion, std::size_t ceiling)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(section, "section"));
        if (section.find(']') != std::string_view::npos || section.find('<') != std::string_view::npos)
        {
            co_return mailxx::fail<flags_and_body>(
                mailxx::errc::imap_invalid_state,
                "IMAP section is not a single body part.");
        }
        if (portion.length > ceiling || portion.length > options_.max_literal_size)
        {
            co_return mailxx::fail<flags_and_body>(
                mailxx::errc::imap_invalid_state,
                "IMAP portion exceeds the caller ceiling.");
        }

        literal_guard_ = literal_expectation{static_cast<std::size_t>(portion.length), ceiling};
        struct guard_reset
        {
            client* self = nullptr;
            ~guard_reset()
            {
                if (self != nullptr)
                    self->literal_guard_.reset();
            }
        } reset{this};

        std::string cmd;
        mailxx::detail::append_sv(cmd, "UID FETCH");
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_uint(cmd, uid);
        mailxx::detail::append_sv(cmd, " (FLAGS BODY.PEEK[");
        mailxx::detail::append_sv(cmd, section);
        mailxx::detail::append_sv(cmd, "]<");
        mailxx::detail::append_uint(cmd, portion.offset);
        mailxx::detail::append_char(cmd, '.');
        mailxx::detail::append_uint(cmd, portion.length);
        mailxx::detail::append_sv(cmd, ">)");

        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await command_impl(cmd));
        if (resp.literals.size() != 1 || resp.literals.front().size() != portion.length)
        {
            co_return mailxx::fail<flags_and_body>(
                mailxx::errc::imap_parse_error,
                "IMAP literal length differs from the requested portion.");
        }
        flags_and_body out;
        out.body = std::move(resp.literals.front());
        for (const auto& line : resp.untagged_lines)
        {
            auto parsed = parse_fetch_flags(line);
            if (!parsed.empty())
            {
                out.flags = std::move(parsed);
                break;
            }
        }
        co_return mailxx::ok(std::move(out));
    }

    awaitable<result<response>> uid_move(std::uint32_t uid, std::string_view mailbox)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        if (!has_capability("MOVE"))
        {
            co_return mailxx::fail<response>(
                mailxx::errc::imap_invalid_state,
                "MOVE is not advertised.");
        }
        std::string box;
        MAILXX_CO_TRY_ASSIGN(box, quoted_mailbox(mailbox));
        std::string cmd;
        mailxx::detail::append_sv(cmd, "UID MOVE");
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_uint(cmd, uid);
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, box);
        co_return co_await command_impl(cmd);
    }

    awaitable<result<response>> enable_capability(std::string_view capability)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        if (!has_capability("ENABLE") || !has_capability(capability))
        {
            co_return mailxx::fail<response>(
                mailxx::errc::imap_invalid_state,
                "IMAP capability is not advertised.");
        }
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(capability, "capability"));
        std::string cmd;
        mailxx::detail::append_sv(cmd, "ENABLE");
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, capability);
        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await command_impl(cmd));
        if (resp.st == status::ok)
            note_enabled(capability);
        co_return mailxx::ok(std::move(resp));
    }

    awaitable<result<response>> enable_condstore()
    {
        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await enable_capability("CONDSTORE"));
        co_return mailxx::ok(std::move(resp));
    }

    awaitable<result<response>> enable_qresync()
    {
        if (!condstore_enabled_)
        {
            response condstore;
            MAILXX_CO_TRY_ASSIGN(condstore, co_await enable_capability("CONDSTORE"));
            if (condstore.st != status::ok)
                co_return mailxx::ok(std::move(condstore));
        }
        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await enable_capability("QRESYNC"));
        co_return mailxx::ok(std::move(resp));
    }

    awaitable<result<response>> enable_utf8()
    {
        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await enable_capability("UTF8=ACCEPT"));
        co_return mailxx::ok(std::move(resp));
    }

    awaitable<result<response>> compress_deflate()
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        if (!has_capability("COMPRESS=DEFLATE"))
        {
            co_return mailxx::fail<response>(
                mailxx::errc::imap_invalid_state,
                "COMPRESS=DEFLATE is not advertised.");
        }
#if !defined(MAILXX_HAS_ZLIB)
        co_return mailxx::fail<response>(
            mailxx::errc::imap_invalid_state,
            "DEFLATE layer is not linked.");
#else
        std::string cmd;
        mailxx::detail::append_sv(cmd, "COMPRESS DEFLATE");
        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await command_impl(cmd));
        if (resp.st != status::ok)
            co_return mailxx::ok(std::move(resp));
        dialog_type* dlg = nullptr;
        MAILXX_CO_TRY_ASSIGN(dlg, dialog_ptr());
        if (!dlg->stream().enable_deflate(options_.max_literal_size))
        {
            break_session();
            co_return mailxx::fail<response>(
                mailxx::errc::imap_invalid_state,
                "DEFLATE layer failed to start.");
        }
        co_return mailxx::ok(std::move(resp));
#endif
    }

    [[nodiscard]] std::optional<std::uint64_t> highest_modseq() const
    {
        return highest_modseq_;
    }

    [[nodiscard]] bool utf8_accept_enabled() const
    {
        return utf8_accept_;
    }

    awaitable<result<response>> fetch(std::string_view seq_set, std::string_view items, bool uid = false)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(seq_set, "seq_set"));
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(items, "items"));

        std::string cmd;
        if (uid)
            mailxx::detail::append_sv(cmd, "UID FETCH");
        else
            mailxx::detail::append_sv(cmd, "FETCH");
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, seq_set);
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, items);

        co_return co_await command_impl(cmd);
    }

    awaitable<result<response>> store(std::string_view seq_set, std::string_view item_name, std::string_view value,
        std::string_view mode, bool uid = false)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(seq_set, "seq_set"));
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(item_name, "item_name"));
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(value, "value"));
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(mode, "mode"));

        std::string cmd;
        if (uid)
            mailxx::detail::append_sv(cmd, "UID STORE");
        else
            mailxx::detail::append_sv(cmd, "STORE");
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, seq_set);
        mailxx::detail::append_space(cmd);
        std::string item = build_store_item(item_name, mode);
        mailxx::detail::append_sv(cmd, item);
        if (!value.empty())
        {
            mailxx::detail::append_space(cmd);
            mailxx::detail::append_sv(cmd, value);
        }

        co_return co_await command_impl(cmd);
    }

    awaitable<result<response>> close()
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await command_impl("CLOSE");
    }

    awaitable<result_void> start_tls(ssl::context& context, std::string sni = {})
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await start_tls_impl(context, std::move(sni));
    }

    awaitable<result<idle_session>> idle_start()
    {
        mailxx::detail::async_mutex::scoped_lock lock;
        MAILXX_CO_TRY_ASSIGN(lock, co_await mutex_.lock());

        std::string tag = std::to_string(++tag_counter_);
        std::string line = tag;
        mailxx::detail::append_space(line);
        mailxx::detail::append_sv(line, "IDLE");

        dialog_type* dlg = nullptr;
        MAILXX_CO_TRY_ASSIGN(dlg, dialog_ptr());
        std::string_view line_view(line);
        MAILXX_TRY_CO_AWAIT(dlg->write_line_view_r(line_view));

        std::string reply_line;
        MAILXX_CO_TRY_ASSIGN(reply_line, co_await dlg->read_line_r());
        if (!reply_line.empty() && reply_line[0] == '+')
            co_return mailxx::ok(idle_session(this, std::move(lock), std::move(tag), true));

        if (is_tagged_line(reply_line, tag))
        {
            response resp;
            resp.tag = tag;
            handle_line(resp, reply_line, tag);
            if (resp.st == status::no)
            {
                co_return imap_fail<idle_session>(
                    error_kind::tagged_no, "IMAP tagged NO.", tag, "IDLE", reply_line, resp);
            }
            if (resp.st == status::bad)
            {
                co_return imap_fail<idle_session>(
                    error_kind::tagged_bad, "IMAP tagged BAD.", tag, "IDLE", reply_line, resp);
            }
            if (resp.st == status::unknown)
            {
                co_return imap_fail<idle_session>(
                    error_kind::parse, "IMAP parse error.", tag, "IDLE", reply_line, resp);
            }
            co_return imap_fail<idle_session>(
                error_kind::continuation_expected,
                "IMAP continuation expected.",
                tag,
                "IDLE",
                reply_line,
                resp);
        }

        response resp;
        resp.tag = tag;
        co_return imap_fail<idle_session>(
            error_kind::continuation_expected,
            "IMAP continuation expected.",
            tag,
            "IDLE",
            reply_line,
            resp);
    }

    awaitable<result<response>> create_mailbox(std::string_view mailbox)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await mailbox_command("CREATE", mailbox);
    }

    awaitable<result<response>> delete_mailbox(std::string_view mailbox)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await mailbox_command("DELETE", mailbox);
    }

    awaitable<result<response>> rename_mailbox(std::string_view from, std::string_view to)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(from, "mailbox"));
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(to, "mailbox"));
        std::string source;
        std::string destination;
        MAILXX_CO_TRY_ASSIGN(source, quoted_mailbox(from));
        MAILXX_CO_TRY_ASSIGN(destination, quoted_mailbox(to));
        std::string cmd;
        mailxx::detail::append_sv(cmd, "RENAME");
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, source);
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, destination);
        co_return co_await command_impl(cmd);
    }

    awaitable<result<response>> expunge()
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await command_impl("EXPUNGE");
    }

    awaitable<result<response>> uid_copy(std::uint32_t uid, std::string_view mailbox)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        std::string cmd;
        mailxx::detail::append_sv(cmd, "UID COPY");
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_uint(cmd, uid);
        mailxx::detail::append_space(cmd);
        std::string box;
        MAILXX_CO_TRY_ASSIGN(box, quoted_mailbox(mailbox));
        mailxx::detail::append_sv(cmd, box);
        co_return co_await command_impl(cmd);
    }

    awaitable<result<std::pair<response, namespaces>>> list_namespaces()
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        if (!has_capability("NAMESPACE"))
        {
            co_return mailxx::fail<std::pair<response, namespaces>>(
                mailxx::errc::imap_invalid_state,
                "NAMESPACE is not advertised.");
        }
        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await command_impl("NAMESPACE"));
        namespaces parsed;
        bool saw = false;
        for (const auto& line : resp.untagged_lines)
        {
            if (!detail::untagged_tail(line, "NAMESPACE"))
                continue;
            auto one = parse_namespace(line);
            if (!one)
            {
                co_return mailxx::fail<std::pair<response, namespaces>>(
                    mailxx::errc::imap_parse_error,
                    "IMAP NAMESPACE response is not readable.");
            }
            parsed = std::move(*one);
            saw = true;
        }
        if (!saw)
            parsed = namespaces{};
        co_return mailxx::ok(std::make_pair(std::move(resp), std::move(parsed)));
    }

    awaitable<result<std::pair<response, std::vector<quota>>>> get_quota_root(std::string_view mailbox)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        if (!has_capability("QUOTA"))
        {
            co_return mailxx::fail<std::pair<response, std::vector<quota>>>(
                mailxx::errc::imap_invalid_state,
                "QUOTA is not advertised.");
        }
        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await mailbox_command("GETQUOTAROOT", mailbox));
        std::vector<quota> quotas;
        for (const auto& line : resp.untagged_lines)
        {
            if (!detail::untagged_tail(line, "QUOTA"))
                continue;
            auto parsed = parse_quota(line);
            if (!parsed)
            {
                co_return mailxx::fail<std::pair<response, std::vector<quota>>>(
                    mailxx::errc::imap_parse_error,
                    "IMAP QUOTA response is not readable.");
            }
            quotas.push_back(std::move(*parsed));
        }
        co_return mailxx::ok(std::make_pair(std::move(resp), std::move(quotas)));
    }

    awaitable<result<std::pair<response, std::vector<std::uint32_t>>>> uid_sort(
        std::string_view criteria, std::string_view charset, std::string_view search)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        if (!has_capability("SORT"))
        {
            co_return mailxx::fail<std::pair<response, std::vector<std::uint32_t>>>(
                mailxx::errc::imap_invalid_state,
                "SORT is not advertised.");
        }
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(criteria, "criteria"));
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(charset, "charset"));
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(search, "search"));
        if (criteria.size() < 2 || criteria.front() != '(' || criteria.back() != ')')
        {
            co_return mailxx::fail<std::pair<response, std::vector<std::uint32_t>>>(
                mailxx::errc::imap_parse_error,
                "SORT criteria must be a parenthesized list.");
        }
        if (!is_imap_atom(charset) || search.empty())
        {
            co_return mailxx::fail<std::pair<response, std::vector<std::uint32_t>>>(
                mailxx::errc::imap_parse_error,
                "SORT charset must be an atom and the search key must be present.");
        }
        std::string cmd;
        mailxx::detail::append_sv(cmd, "UID SORT");
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, criteria);
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, charset);
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, search);
        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await command_impl(cmd));
        std::vector<std::uint32_t> ids;
        for (const auto& line : resp.untagged_lines)
        {
            auto parsed = parse_sort_ids(line);
            if (!parsed.empty())
                ids.insert(ids.end(), parsed.begin(), parsed.end());
        }
        co_return mailxx::ok(std::make_pair(std::move(resp), std::move(ids)));
    }

    awaitable<result<std::pair<response, std::vector<thread_node>>>> uid_thread(
        std::string_view algorithm, std::string_view charset, std::string_view search)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(algorithm, "algorithm"));
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(charset, "charset"));
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(search, "search"));
        if (!is_imap_atom(algorithm) || !is_imap_atom(charset) || search.empty())
        {
            co_return mailxx::fail<std::pair<response, std::vector<thread_node>>>(
                mailxx::errc::imap_parse_error,
                "THREAD algorithm and charset must be atoms.");
        }
        const std::string capability_name = std::string("THREAD=") + to_upper_ascii(algorithm);
        if (!has_capability(capability_name))
        {
            co_return mailxx::fail<std::pair<response, std::vector<thread_node>>>(
                mailxx::errc::imap_invalid_state,
                "THREAD algorithm is not advertised.");
        }
        std::string cmd;
        mailxx::detail::append_sv(cmd, "UID THREAD");
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, algorithm);
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, charset);
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, search);
        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await command_impl(cmd));
        std::vector<thread_node> threads;
        for (const auto& line : resp.untagged_lines)
        {
            if (!detail::untagged_tail(line, "THREAD"))
                continue;
            auto parsed = parse_thread(line);
            if (!parsed)
            {
                co_return mailxx::fail<std::pair<response, std::vector<thread_node>>>(
                    mailxx::errc::imap_parse_error,
                    "IMAP THREAD response is not readable.");
            }
            threads.insert(threads.end(), std::make_move_iterator(parsed->begin()), std::make_move_iterator(parsed->end()));
        }
        co_return mailxx::ok(std::make_pair(std::move(resp), std::move(threads)));
    }

    awaitable<result<envelope>> uid_fetch_envelope(std::uint32_t uid)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await uid_fetch_items(uid, "ENVELOPE"));
        auto parsed = parse_envelope(join_fetch_text(resp), resp.literals);
        if (!parsed)
            co_return mailxx::fail<envelope>(mailxx::errc::imap_parse_error, "IMAP ENVELOPE response is not readable.");
        co_return mailxx::ok(std::move(*parsed));
    }

    awaitable<result<body_field>> uid_fetch_bodystructure(std::uint32_t uid)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await uid_fetch_items(uid, "BODYSTRUCTURE"));
        auto parsed = parse_bodystructure(join_fetch_text(resp), resp.literals);
        if (!parsed)
            co_return mailxx::fail<body_field>(mailxx::errc::imap_parse_error, "IMAP BODYSTRUCTURE response is not readable.");
        co_return mailxx::ok(std::move(*parsed));
    }

    awaitable<result<std::pair<response, folder_status>>> status_mailbox(std::string_view mailbox)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        std::string box;
        MAILXX_CO_TRY_ASSIGN(box, quoted_mailbox(mailbox));
        std::string cmd;
        mailxx::detail::append_sv(cmd, "STATUS");
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, box);
        mailxx::detail::append_sv(cmd, " (MESSAGES RECENT UNSEEN UIDNEXT UIDVALIDITY");
        if (condstore_enabled_ || has_capability("CONDSTORE"))
            mailxx::detail::append_sv(cmd, " HIGHESTMODSEQ");
        mailxx::detail::append_char(cmd, ')');
        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await command_impl(cmd));
        folder_status status;
        for (const auto& line : resp.untagged_lines)
        {
            if (auto parsed = parse_status(line))
                status = std::move(*parsed);
        }
        co_return mailxx::ok(std::make_pair(std::move(resp), std::move(status)));
    }

    awaitable<result<response>> subscribe(std::string_view mailbox)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await mailbox_command("SUBSCRIBE", mailbox);
    }

    awaitable<result<response>> unsubscribe(std::string_view mailbox)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await mailbox_command("UNSUBSCRIBE", mailbox);
    }

    awaitable<result<std::pair<response, std::vector<mailbox_folder>>>> list_subscribed(
        std::string_view reference, std::string_view pattern)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        co_return co_await list_mailboxes("LSUB", reference, pattern);
    }

    awaitable<result<response>> uid_expunge(std::uint32_t uid)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        if (!has_capability("UIDPLUS"))
        {
            co_return mailxx::fail<response>(
                mailxx::errc::imap_invalid_state,
                "UIDPLUS is not advertised.");
        }
        std::string cmd;
        mailxx::detail::append_sv(cmd, "UID EXPUNGE");
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_uint(cmd, uid);
        co_return co_await command_impl(cmd);
    }

    awaitable<result<response>> unselect()
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        if (!has_capability("UNSELECT"))
        {
            co_return mailxx::fail<response>(
                mailxx::errc::imap_invalid_state,
                "UNSELECT is not advertised.");
        }
        co_return co_await command_impl("UNSELECT");
    }

    awaitable<result<response>> uid_fetch_changedsince(std::uint32_t uid, std::string_view items, std::uint64_t modseq)
    {
        mailxx::detail::async_mutex::scoped_lock guard;
        MAILXX_CO_TRY_ASSIGN(guard, co_await mutex_.lock());
        if (!condstore_enabled_ && !has_capability("CONDSTORE"))
        {
            co_return mailxx::fail<response>(
                mailxx::errc::imap_invalid_state,
                "CONDSTORE is not advertised.");
        }
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(items, "items"));
        if (items.empty() || items.find('(') != std::string_view::npos)
        {
            co_return mailxx::fail<response>(
                mailxx::errc::imap_parse_error,
                "CHANGEDSINCE items must be a bare fetch list.");
        }
        std::string cmd;
        mailxx::detail::append_sv(cmd, "UID FETCH");
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_uint(cmd, uid);
        mailxx::detail::append_sv(cmd, " (");
        mailxx::detail::append_sv(cmd, items);
        mailxx::detail::append_sv(cmd, ") (CHANGEDSINCE ");
        mailxx::detail::append_uint(cmd, modseq);
        mailxx::detail::append_char(cmd, ')');
        co_return co_await command_impl(cmd);
    }

private:
    struct capabilities_cache
    {
        bool sasl_ir = false;
        std::vector<std::string> auth_mechanisms;
        std::vector<std::string> raw_tokens;

        void reset()
        {
            sasl_ir = false;
            auth_mechanisms.clear();
            raw_tokens.clear();
        }
    };

    [[nodiscard]] mailxx::detail::error_detail imap_detail(
        std::string_view tag,
        std::string_view command,
        std::string_view tagged_line,
        std::size_t untagged_count,
        std::size_t literals_count) const
    {
        std::string command_value;
        std::string tagged_value;
        if (options_.redact_secrets_in_trace)
        {
            command_value = mailxx::detail::redact_line(command);
            tagged_value = mailxx::detail::redact_line(tagged_line);
        }
        else
        {
            command_value.assign(command.begin(), command.end());
            tagged_value.assign(tagged_line.begin(), tagged_line.end());
        }
        return mailxx::imap::make_imap_detail(tag, command_value, tagged_value, untagged_count, literals_count);
    }

    [[nodiscard]] mailxx::detail::error_detail imap_detail(
        std::string_view tag,
        std::string_view command,
        std::string_view tagged_line,
        const response& resp) const
    {
        return imap_detail(tag, command, tagged_line, resp.untagged_lines.size(), resp.literals.size());
    }

    template<typename T>
    [[nodiscard]] result<T> imap_fail(
        error_kind kind,
        std::string_view message,
        std::string_view tag,
        std::string_view command,
        std::string_view tagged_line,
        std::size_t untagged_count,
        std::size_t literals_count) const
    {
        return mailxx::fail<T>(
            map_imap_error(kind),
            std::string(message),
            imap_detail(tag, command, tagged_line, untagged_count, literals_count));
    }

    template<typename T>
    [[nodiscard]] result<T> imap_fail(
        error_kind kind,
        std::string_view message,
        std::string_view tag,
        std::string_view command,
        std::string_view tagged_line,
        const response& resp) const
    {
        return imap_fail<T>(kind, message, tag, command, tagged_line,
            resp.untagged_lines.size(), resp.literals.size());
    }

    [[nodiscard]] static std::string_view tagged_line_or_text(const response& resp) noexcept
    {
        if (!resp.tagged_lines.empty())
            return resp.tagged_lines.back();
        return resp.text;
    }

    result<std::string> resolve_sni(std::string_view host, std::string sni) const
    {
        if (sni.empty())
            sni.assign(host.begin(), host.end());
        if (mailxx::detail::contains_crlf_or_nul(sni))
        {
            return mailxx::fail<std::string>(
                map_imap_error(error_kind::parse),
                "Invalid sni: CR/LF or NUL not allowed.",
                imap_detail({}, "SNI", {}, 0, 0));
        }
        return mailxx::ok(std::move(sni));
    }

    result<dialog_type*> dialog_ptr()
    {
        if (!dialog_.has_value())
            return mailxx::fail<dialog_type*>(
                mailxx::errc::imap_invalid_state,
                "Connection is not established.",
                imap_detail({}, "CONNECT", {}, 0, 0));
        return mailxx::ok(&*dialog_);
    }

    void configure_trace()
    {
        if (!dialog_.has_value())
            return;
        dialog_->set_trace_protocol("IMAP");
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
        mailxx::detail::append_sv(line, " literal bytes=");
        mailxx::detail::append_uint(line, static_cast<std::uint64_t>(bytes));
        if (options_.redact_secrets_in_trace)
            line = mailxx::detail::redact_line(line);
        logger.trace_protocol("IMAP", mailxx::log::direction::send, line);
    }

    void reset_capabilities() noexcept
    {
        capabilities_.reset();
        capabilities_known_ = false;
    }

    awaitable<result_void> connect_impl(const std::string& host, const std::string& service,
        mailxx::net::tls_mode mode = mailxx::net::tls_mode::none,
        ssl::context* tls_ctx = nullptr, std::string sni = {})
    {
        if (dialog_.has_value())
            co_return mailxx::fail<void>(
                mailxx::errc::imap_invalid_state,
                "Connection is already established.",
                imap_detail({}, "CONNECT", {}, 0, 0));
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(host, "host"));
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(service, "service"));
        remote_host_ = host;

        tcp::resolver resolver(executor_);
        auto [resolve_ec, endpoints] =
            co_await resolver.async_resolve(host, service, mailxx::asio::use_nothrow_awaitable);
        if (resolve_ec)
            co_return mailxx::fail<void>(mailxx::error_from_asio(resolve_ec, mailxx::net::io_stage::resolve));

        mailxx::net::upgradable_stream stream(executor_);
        if (options_.timeout)
            options_.timeouts.default_timeout = *options_.timeout;
        mailxx::asio::error_code connect_ec;
        if (options_.require_loopback)
        {
            const auto loopback = mailxx::net::loopback_endpoints(endpoints);
            if (loopback.empty())
                co_return mailxx::fail<void>(mailxx::errc::net_connect_failed, "Loopback address required.", host);
            connect_ec = co_await mailxx::net::connect_with_timeout(
                stream.lowest_layer(), loopback, options_.timeouts.get_connect());
        }
        else
        {
            connect_ec = co_await mailxx::net::connect_with_timeout(
                stream.lowest_layer(), endpoints, options_.timeouts.get_connect());
        }
        if (connect_ec)
            co_return mailxx::fail<void>(mailxx::error_from_asio(connect_ec, mailxx::net::io_stage::connect));

        if (options_.require_loopback)
        {
            mailxx::asio::error_code remote_ec;
            const auto remote = stream.lowest_layer().remote_endpoint(remote_ec);
            if (remote_ec || !mailxx::net::is_loopback_address(remote.address()))
            {
                mailxx::asio::error_code close_ec;
                stream.lowest_layer().close(close_ec);
                co_return mailxx::fail<void>(mailxx::errc::net_connect_failed, "Loopback address required.", host);
            }
        }

        if (mode == mailxx::net::tls_mode::implicit)
        {
            if (tls_ctx == nullptr)
                co_return mailxx::fail<void>(
                    mailxx::errc::imap_invalid_state,
                    "TLS context is required.",
                    imap_detail({}, "CONNECT", "Implicit TLS needs a context.", 0, 0));
            std::string resolved_sni;
            MAILXX_CO_TRY_ASSIGN(resolved_sni, resolve_sni(host, std::move(sni)));
            MAILXX_TRY_CO_AWAIT(start_tls_stream(stream, *tls_ctx, std::move(resolved_sni)));
        }

        dialog_.emplace(std::move(stream), options_.max_line_length, options_.timeouts.get_greeting());
        configure_trace();
        tag_counter_ = 0;
        session_broken_ = false;
        reset_selection();
        literal_guard_.reset();
        literal_plus_.reset();
        condstore_enabled_ = false;
        qresync_enabled_ = false;
        utf8_accept_ = false;
        reset_capabilities();

        if (mode == mailxx::net::tls_mode::starttls && options_.auto_starttls)
        {
            if (tls_ctx == nullptr)
                co_return mailxx::fail<void>(
                    mailxx::errc::imap_invalid_state,
                    "TLS context is required.",
                    imap_detail({}, "STARTTLS", "STARTTLS needs a context.", 0, 0));
            MAILXX_TRY_CO_AWAIT(read_greeting_impl());
            MAILXX_TRY_CO_AWAIT(start_tls_impl(*tls_ctx, std::move(sni)));
            MAILXX_TRY_CO_AWAIT(capability_impl());
        }

        co_return mailxx::ok();
    }

    awaitable<result<response>> read_greeting_impl()
    {
        response resp;
        dialog_type* dlg = nullptr;
        MAILXX_CO_TRY_ASSIGN(dlg, dialog_ptr());
        std::string line;
        MAILXX_CO_TRY_ASSIGN(line, co_await dlg->read_line_r());
        handle_line(resp, line, std::string_view{});
        update_literal_plus_from_line(line);
        MAILXX_TRY_CO_AWAIT(read_literal_if_present(*dlg, resp, line, resp.tag, "GREETING"));
        co_return finalize_response(std::move(resp), "GREETING");
    }

    awaitable<result<response>> login_impl(std::string_view username, std::string_view password)
    {
        dialog_type* dlg = nullptr;
        MAILXX_CO_TRY_ASSIGN(dlg, dialog_ptr());
        MAILXX_CO_TRY_VOID(enforce_auth_tls_policy(*dlg));
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(username, "username"));
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(password, "password"));
        std::string user;
        MAILXX_CO_TRY_ASSIGN(user, mailxx::imap::to_astring(username));
        std::string pass;
        MAILXX_CO_TRY_ASSIGN(pass, mailxx::imap::to_astring(password));
        mailxx::detail::secret_guard wipe_pass(&pass);
        std::string cmd;
        mailxx::detail::append_sv(cmd, "LOGIN");
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, user);
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, pass);
        mailxx::detail::secret_guard wipe_cmd(&cmd);
        co_return co_await command_impl(cmd);
    }

    awaitable<result<response>> capability_impl()
    {
        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await command_impl("CAPABILITY"));
        update_literal_plus(resp);
        parse_capabilities(resp);
        capabilities_known_ = true;
        co_return mailxx::ok(std::move(resp));
    }

    awaitable<result<response>> authenticate_impl(credentials cred, auth_method method)
    {
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(cred.username, "username"));
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(cred.secret, "secret"));

        if (!capabilities_known_
            && (method == auth_method::auto_detect || method == auth_method::plain || method == auth_method::xoauth2))
        {
            MAILXX_TRY_CO_AWAIT(capability_impl());
        }

        auth_method resolved = method;
        if (method == auth_method::auto_detect)
            resolved = resolve_auth_method();

        switch (resolved)
        {
            case auth_method::plain:
                co_return co_await authenticate_plain_impl(cred);
            case auth_method::xoauth2:
                co_return co_await authenticate_xoauth2_impl(cred);
            case auth_method::login:
                co_return co_await login_impl(cred.username, cred.secret);
            case auth_method::auto_detect:
                break;
        }

        co_return co_await login_impl(cred.username, cred.secret);
    }

    awaitable<result<response>> authenticate_plain_impl(const credentials& cred)
    {
        dialog_type* dlg = nullptr;
        MAILXX_CO_TRY_ASSIGN(dlg, dialog_ptr());
        MAILXX_CO_TRY_VOID(enforce_auth_tls_policy(*dlg));
        auto encoded_res = mailxx::sasl::encode_plain(cred.username, cred.secret);
        if (!encoded_res)
        {
            co_return mailxx::fail<response>(
                encoded_res.error().code,
                "AUTHENTICATE PLAIN encoding failure.",
                format_codec_error(encoded_res.error()));
        }
        std::string encoded = std::move(*encoded_res);
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(encoded, "sasl_plain"));

        if (capabilities_.sasl_ir)
        {
            std::string cmd;
            mailxx::detail::append_sv(cmd, "AUTHENTICATE PLAIN");
            mailxx::detail::append_space(cmd);
            mailxx::detail::append_sv(cmd, encoded);
            co_return co_await command_with_one_continuation(cmd, "");
        }

        co_return co_await command_with_one_continuation("AUTHENTICATE PLAIN", encoded);
    }

    awaitable<result<response>> authenticate_xoauth2_impl(const credentials& cred)
    {
        dialog_type* dlg = nullptr;
        MAILXX_CO_TRY_ASSIGN(dlg, dialog_ptr());
        MAILXX_CO_TRY_VOID(enforce_auth_tls_policy(*dlg));
        auto encoded_res = mailxx::sasl::encode_xoauth2(cred.username, cred.secret);
        if (!encoded_res)
        {
            co_return mailxx::fail<response>(
                encoded_res.error().code,
                "AUTHENTICATE XOAUTH2 encoding failure.",
                format_codec_error(encoded_res.error()));
        }
        std::string encoded = std::move(*encoded_res);
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(encoded, "sasl_xoauth2"));

        if (capabilities_.sasl_ir)
        {
            std::string cmd;
            mailxx::detail::append_sv(cmd, "AUTHENTICATE XOAUTH2");
            mailxx::detail::append_space(cmd);
            mailxx::detail::append_sv(cmd, encoded);
            co_return co_await command_with_one_continuation(cmd, "");
        }

        co_return co_await command_with_one_continuation("AUTHENTICATE XOAUTH2", encoded);
    }

    awaitable<result_void> start_tls_impl(ssl::context& context, std::string sni)
    {
        MAILXX_TRY_CO_AWAIT(command_impl("STARTTLS"));

        dialog_type* dlg = nullptr;
        MAILXX_CO_TRY_ASSIGN(dlg, dialog_ptr());
        const std::size_t max_len = dlg->max_line_length();
        const auto timeout = dlg->timeout();

        mailxx::net::upgradable_stream stream = std::move(dlg->stream());
        dialog_.reset();

        std::string resolved_sni;
        MAILXX_CO_TRY_ASSIGN(resolved_sni, resolve_sni(remote_host_, std::move(sni)));
        MAILXX_TRY_CO_AWAIT(start_tls_stream(stream, context, std::move(resolved_sni)));

        dialog_.emplace(std::move(stream), max_len, timeout);
        configure_trace();
        reset_capabilities();
        co_return mailxx::ok();
    }

    awaitable<result_void> start_tls_stream(mailxx::net::upgradable_stream& stream,
        ssl::context& context, std::string sni)
    {
        auto tls_res = co_await stream.start_tls(context, std::move(sni), options_.tls);
        if (!tls_res)
            co_return mailxx::fail<void>(std::move(tls_res).error());
        co_return mailxx::ok();
    }

    awaitable<result<response>> command_impl(std::string_view cmd,
        std::optional<std::size_t> sync_limit = std::nullopt)
    {
        if (session_broken_)
        {
            co_return mailxx::fail<response>(
                mailxx::errc::imap_invalid_state,
                "IMAP session is closed.");
        }
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(cmd, "command"));
        if (options_.timeout)
            options_.timeouts.default_timeout = *options_.timeout;
        if (dialog_)
        {
            const bool auth = cmd.starts_with("LOGIN") || cmd.starts_with("AUTHENTICATE");
            if (auth)
                dialog_->timeout(options_.timeouts.get_auth());
            else if (cmd.starts_with("STARTTLS"))
                dialog_->timeout(options_.timeouts.get_starttls());
            else
                dialog_->timeout(options_.timeouts.get_command());
        }

        std::string tag = std::to_string(++tag_counter_);

        std::string line = tag;
        if (!cmd.empty())
        {
            mailxx::detail::append_space(line);
            mailxx::detail::append_sv(line, cmd);
        }
        mailxx::detail::secret_guard wipe_line(&line);

        dialog_type* dlg = nullptr;
        MAILXX_CO_TRY_ASSIGN(dlg, dialog_ptr());
        std::string_view line_view(line);
        MAILXX_TRY_CO_AWAIT(dlg->write_line_view_r(line_view));
        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await read_response_impl(*dlg, tag, cmd, sync_limit));
        // SELECT/EXAMINE release the previous selection even if the new
        // mailbox cannot be opened. Check response codes only on success.
        const auto verb = split_token(ltrim(cmd)).first;
        if (detail::iequals_ascii(verb, "SELECT") || detail::iequals_ascii(verb, "EXAMINE"))
            reset_selection();
        auto result = finalize_response(std::move(resp), cmd);
        if (!result)
            co_return result;
        if (detail::iequals_ascii(verb, "CLOSE") || detail::iequals_ascii(verb, "UNSELECT") ||
            detail::iequals_ascii(verb, "LOGOUT"))
            reset_selection();
        else
        {
            MAILXX_CO_TRY_VOID(note_uid_validity(*result));
            note_modseq(*result);
        }
        co_return result;
    }

    result_void enforce_auth_tls_policy(dialog_type& dlg)
    {
        if (dlg.stream().is_tls() || !options_.require_tls_for_auth)
            return mailxx::ok();
        if (options_.allow_cleartext_auth)
        {
            MAILXX_WARN("AUTH without TLS allowed by configuration.");
            return mailxx::ok();
        }
        return mailxx::fail<void>(
            mailxx::errc::imap_invalid_state,
            "TLS required for authentication; call start_tls() or use tls_mode::implicit",
            imap_detail({}, "AUTH", "tls required", 0, 0));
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

    awaitable<result<response>> command_with_one_continuation(
        std::string_view cmd, std::string_view continuation_line)
    {
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(cmd, "command"));
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(continuation_line, "continuation"));

        std::string tag = std::to_string(++tag_counter_);

        std::string line = tag;
        if (!cmd.empty())
        {
            mailxx::detail::append_space(line);
            mailxx::detail::append_sv(line, cmd);
        }

        dialog_type* dlg = nullptr;
        MAILXX_CO_TRY_ASSIGN(dlg, dialog_ptr());
        std::string_view line_view(line);
        MAILXX_TRY_CO_AWAIT(dlg->write_line_view_r(line_view));

        response resp;
        resp.tag = tag;

        bool continuation_sent = false;
        while (true)
        {
            std::string resp_line;
            MAILXX_CO_TRY_ASSIGN(resp_line, co_await dlg->read_line_r());
            handle_line(resp, resp_line, tag);
            MAILXX_TRY_CO_AWAIT(read_literal_if_present(*dlg, resp, resp_line, tag, cmd));

            if (!continuation_sent && !resp_line.empty() && resp_line[0] == '+')
            {
                continuation_sent = true;
                std::string continuation_payload(continuation_line);
                std::string_view continuation_view(continuation_payload);
                MAILXX_TRY_CO_AWAIT(dlg->write_line_view_r(continuation_view));
            }

            if (is_tagged_line(resp_line, tag))
                break;
        }

        if (!continuation_sent)
        {
            if (resp.st == status::no)
            {
                co_return imap_fail<response>(
                    error_kind::tagged_no,
                    "IMAP tagged NO.",
                    tag,
                    cmd,
                    tagged_line_or_text(resp),
                    resp);
            }
            if (resp.st == status::bad)
            {
                co_return imap_fail<response>(
                    error_kind::tagged_bad,
                    "IMAP tagged BAD.",
                    tag,
                    cmd,
                    tagged_line_or_text(resp),
                    resp);
            }
            if (resp.st == status::unknown)
            {
                co_return imap_fail<response>(
                    error_kind::parse,
                    "IMAP parse error.",
                    tag,
                    cmd,
                    tagged_line_or_text(resp),
                    resp);
            }
            co_return imap_fail<response>(
                error_kind::continuation_expected,
                "IMAP continuation expected.",
                tag,
                cmd,
                tagged_line_or_text(resp),
                resp);
        }

        co_return finalize_response(std::move(resp), cmd);
    }

    awaitable<result<response>> append_literal_impl(std::string_view mailbox, std::string_view data,
        std::string_view flags, std::string_view date_time, mailxx::detail::message_stream* stream)
    {
        const auto size = stream ? stream->size() : data.size();
        const bool use_literal_plus = literal_plus_.has_value() && *literal_plus_;
        std::string cmd;
        MAILXX_CO_TRY_ASSIGN(cmd, mailxx::imap::detail::build_append_command(
            mailbox, size, flags, date_time, use_literal_plus, utf8_accept_));

        std::string tag = std::to_string(++tag_counter_);
        std::string line = tag;
        mailxx::detail::append_space(line);
        mailxx::detail::append_sv(line, cmd);

        dialog_type* dlg = nullptr;
        MAILXX_CO_TRY_ASSIGN(dlg, dialog_ptr());
        struct append_guard
        {
            client& owner;
            bool complete = false;
            ~append_guard()
            {
                if (!complete)
                    owner.break_session();
            }
        } transfer{*this};
        std::string_view line_view(line);
        MAILXX_TRY_CO_AWAIT(dlg->write_line_view_r(line_view));

        response resp;
        resp.tag = tag;

        if (!use_literal_plus)
        {
            bool got_continuation = false;
            while (true)
            {
                std::string resp_line;
                MAILXX_CO_TRY_ASSIGN(resp_line, co_await dlg->read_line_r());
                handle_line(resp, resp_line, tag);
                MAILXX_TRY_CO_AWAIT(read_literal_if_present(*dlg, resp, resp_line, tag, cmd));

                if (!resp_line.empty() && resp_line[0] == '+')
                {
                    got_continuation = true;
                    break;
                }

                if (is_tagged_line(resp_line, tag))
                {
                    transfer.complete = true;
                    if (resp.st == status::no)
                    {
                        co_return imap_fail<response>(
                            error_kind::tagged_no,
                            "IMAP tagged NO.",
                            tag,
                            cmd,
                            tagged_line_or_text(resp),
                            resp);
                    }
                    if (resp.st == status::bad)
                    {
                        co_return imap_fail<response>(
                            error_kind::tagged_bad,
                            "IMAP tagged BAD.",
                            tag,
                            cmd,
                            tagged_line_or_text(resp),
                            resp);
                    }
                    if (resp.st == status::unknown)
                    {
                        co_return imap_fail<response>(
                            error_kind::parse,
                            "IMAP parse error.",
                            tag,
                            cmd,
                            tagged_line_or_text(resp),
                            resp);
                    }
                    co_return imap_fail<response>(
                        error_kind::continuation_expected,
                        "IMAP continuation expected.",
                        tag,
                        cmd,
                        tagged_line_or_text(resp),
                        resp);
                }
            }

            if (!got_continuation)
            {
                co_return imap_fail<response>(
                    error_kind::continuation_expected,
                    "IMAP continuation expected.",
                    tag,
                    cmd,
                    tagged_line_or_text(resp),
                    resp);
            }
        }

        trace_payload("APPEND", size);
        dlg->timeout(options_.timeouts.get_data_transfer(size));
        result_void written;
        if (stream)
        {
            written = co_await stream->write_to([dlg](std::string_view block) -> awaitable<result_void> {
                co_return co_await dlg->write_raw_view_r(block);
            });
        }
        else if (!data.empty())
            written = co_await dlg->write_raw_view_r(data);

        // The literal length excludes the command's final CRLF.
        constexpr std::string_view end_command = "\r\n";
        if (written)
            written = co_await dlg->write_raw_view_r(end_command);
        if (!written)
            co_return fail<response>(std::move(written).error());
        dlg->timeout(options_.timeouts.get_command());
        MAILXX_TRY_CO_AWAIT(read_response_until_tag(*dlg, resp, tag, cmd));
        transfer.complete = true;
        co_return finalize_response(std::move(resp), cmd);
    }

    awaitable<result<response>> read_response_impl(dialog_type& dlg, const std::string& tag, std::string_view command,
        std::optional<std::size_t> sync_limit)
    {
        response resp;
        resp.tag = tag;

        MAILXX_TRY_CO_AWAIT(read_response_until_tag(dlg, resp, tag, command, sync_limit));
        co_return mailxx::ok(std::move(resp));
    }

    awaitable<result_void> read_response_until_tag(dialog_type& dlg, response& resp, const std::string& tag,
        std::string_view command, std::optional<std::size_t> sync_limit = std::nullopt)
    {
        while (true)
        {
            std::string line;
            MAILXX_CO_TRY_ASSIGN(line, co_await dlg.read_line_r());
            // A metadata sync expects only flag data and mailbox status lines.
            // Bound the response while reading, before allocating any literal.
            constexpr std::size_t status_allowance = 64;
            if (sync_limit && ((resp.untagged_lines.size() > *sync_limit &&
                resp.untagged_lines.size() - *sync_limit > status_allowance) ||
                parse_literal_suffix(line).state != literal_suffix_state::none))
            {
                break_session();
                co_return fail_void(errc::imap_parse_error, "Unexpected IMAP sync response size or literal.");
            }
            handle_line(resp, line, tag);
            MAILXX_TRY_CO_AWAIT(read_literal_if_present(dlg, resp, line, tag, command));

            if (is_tagged_line(line, tag))
                break;
        }
        co_return mailxx::ok();
    }

    enum class literal_suffix_state
    {
        none,
        ok,
        overflow
    };

    struct literal_suffix
    {
        literal_suffix_state state = literal_suffix_state::none;
        std::size_t size = 0;
    };

    [[nodiscard]] awaitable<result_void> read_literal_if_present(dialog_type& dlg, response& resp,
        std::string_view line, std::string_view tag, std::string_view command)
    {
        const literal_suffix parsed = parse_literal_suffix(line);
        if (parsed.state == literal_suffix_state::none)
            co_return mailxx::ok();

        if (parsed.state == literal_suffix_state::overflow)
        {
            co_return imap_fail<void>(
                error_kind::parse,
                "IMAP literal size overflow.",
                tag,
                command,
                line,
                resp);
        }

        if (literal_guard_)
        {
            const std::size_t ceiling = literal_guard_->ceiling;
            if (parsed.size > ceiling || parsed.size > options_.max_literal_size)
            {
                break_session();
                auto detail = imap_detail(tag, command, line, resp.untagged_lines.size(), resp.literals.size());
                detail.add_int("literal_size", static_cast<std::uint64_t>(parsed.size));
                detail.add_int("literal_ceiling", static_cast<std::uint64_t>(ceiling));
                co_return mailxx::fail_void(
                    map_imap_error(error_kind::parse),
                    "IMAP literal exceeds caller ceiling.",
                    std::move(detail));
            }
            if (parsed.size != literal_guard_->length)
            {
                std::string discarded;
                MAILXX_CO_TRY_ASSIGN(discarded, co_await dlg.read_exactly_r(parsed.size));
                mailxx::detail::secure_clear(discarded);
                co_return mailxx::ok();
            }
        }
        else if (parsed.size > options_.max_literal_size)
        {
            auto detail = imap_detail(tag, command, line, resp.untagged_lines.size(), resp.literals.size());
            detail.add_int("literal_size", static_cast<std::uint64_t>(parsed.size));
            detail.add_int("max_literal_size", static_cast<std::uint64_t>(options_.max_literal_size));
            co_return mailxx::fail_void(
                map_imap_error(error_kind::parse),
                "IMAP literal exceeds configured limit.",
                std::move(detail));
        }

        std::string literal;
        MAILXX_CO_TRY_ASSIGN(literal, co_await dlg.read_exactly_r(parsed.size));
        if (literal.size() != parsed.size)
        {
            co_return imap_fail<void>(
                error_kind::parse,
                "IMAP literal size mismatch.",
                tag,
                command,
                line,
                resp);
        }

        resp.literals.push_back(std::move(literal));
        co_return mailxx::ok();
    }

    static literal_suffix parse_literal_suffix(std::string_view line)
    {
        if (line.size() < 3 || line.back() != '}')
            return {};

        const auto brace = line.rfind('{');
        if (brace == std::string_view::npos)
            return {};

        std::string_view inner = line.substr(brace + 1, line.size() - brace - 2);
        if (inner.empty())
            return {};

        if (inner.back() == '+')
            inner.remove_suffix(1);
        if (inner.empty())
            return {};

        for (char ch : inner)
        {
            if (ch < '0' || ch > '9')
                return {};
        }

        std::size_t value = 0;
        const auto [ptr, ec] = std::from_chars(inner.data(), inner.data() + inner.size(), value);
        if (ptr != inner.data() + inner.size())
            return {};
        if (ec == std::errc::result_out_of_range)
            return {literal_suffix_state::overflow, 0};
        if (ec != std::errc{})
            return {};
        return {literal_suffix_state::ok, value};
    }

    static bool is_tagged_line(std::string_view line, std::string_view tag)
    {
        if (tag.empty() || line.size() < tag.size())
            return false;
        if (!line.starts_with(tag))
            return false;
        if (line.size() <= tag.size())
            return false;
        return line[tag.size()] == ' ';
    }

    static std::string_view ltrim(std::string_view text)
    {
        while (!text.empty() && text.front() == ' ')
            text.remove_prefix(1);
        return text;
    }

    static bool iequals_ascii(std::string_view a, std::string_view b)
    {
        if (a.size() != b.size())
            return false;
        for (std::size_t i = 0; i < a.size(); ++i)
        {
            char ca = a[i];
            char cb = b[i];
            if (ca >= 'a' && ca <= 'z')
                ca = static_cast<char>(ca - ('a' - 'A'));
            if (cb >= 'a' && cb <= 'z')
                cb = static_cast<char>(cb - ('a' - 'A'));
            if (ca != cb)
                return false;
        }
        return true;
    }

    static bool starts_with_ci(std::string_view text, std::string_view prefix)
    {
        if (text.size() < prefix.size())
            return false;
        return iequals_ascii(text.substr(0, prefix.size()), prefix);
    }

    static std::pair<std::string_view, std::string_view> split_token(std::string_view text)
    {
        text = ltrim(text);
        auto pos = text.find(' ');
        if (pos == std::string_view::npos)
            return {text, std::string_view{}};
        return {text.substr(0, pos), ltrim(text.substr(pos + 1))};
    }

    static bool parse_quoted_string(std::string_view& text, std::string& out)
    {
        text = ltrim(text);
        if (text.empty() || text.front() != '"')
            return false;
        text.remove_prefix(1);
        out.clear();
        while (!text.empty())
        {
            char ch = text.front();
            text.remove_prefix(1);
            if (ch == '"')
            {
                text = ltrim(text);
                return true;
            }
            if (ch == '\\' && !text.empty())
            {
                out.push_back(text.front());
                text.remove_prefix(1);
                continue;
            }
            out.push_back(ch);
        }
        return false;
    }

    static bool parse_atom(std::string_view& text, std::string& out)
    {
        text = ltrim(text);
        if (text.empty())
            return false;
        auto pos = text.find(' ');
        std::string_view token = pos == std::string_view::npos ? text : text.substr(0, pos);
        out.assign(token.begin(), token.end());
        text = pos == std::string_view::npos ? std::string_view{} : ltrim(text.substr(pos + 1));
        return true;
    }

    static bool parse_quoted_or_atom(std::string_view& text, std::string& out)
    {
        text = ltrim(text);
        if (text.empty())
            return false;
        if (text.front() == '"')
            return parse_quoted_string(text, out);
        return parse_atom(text, out);
    }

    static void parse_list_attributes(std::string_view attrs, std::vector<std::string>& out)
    {
        out.clear();
        attrs = ltrim(attrs);
        while (!attrs.empty())
        {
            auto [token, rest] = split_token(attrs);
            if (!token.empty())
                out.emplace_back(token.begin(), token.end());
            attrs = rest;
        }
    }

    static bool parse_list_line(std::string_view line, mailbox_folder& folder)
    {
        line = ltrim(line);
        auto [star, rest] = split_token(line);
        if (star != "*")
            return false;
        auto [keyword, rest2] = split_token(rest);
        if (!iequals_ascii(keyword, "LIST") && !iequals_ascii(keyword, "LSUB"))
            return false;
        rest2 = ltrim(rest2);
        if (rest2.empty() || rest2.front() != '(')
            return false;
        auto close = rest2.find(')');
        if (close == std::string_view::npos)
            return false;
        std::string_view attrs = rest2.substr(1, close - 1);
        parse_list_attributes(attrs, folder.attributes);

        rest2 = ltrim(rest2.substr(close + 1));
        std::string delimiter_token;
        if (!parse_quoted_or_atom(rest2, delimiter_token))
            return false;
        if (!delimiter_token.empty() && !iequals_ascii(delimiter_token, "NIL"))
            folder.delimiter = delimiter_token.front();
        else
            folder.delimiter = '\0';

        std::string name_token;
        if (!parse_quoted_or_atom(rest2, name_token))
            return false;
        if (!iequals_ascii(name_token, "NIL"))
            folder.name = std::move(name_token);
        else
            folder.name.clear();

        return true;
    }

    static std::string build_store_item(std::string_view item_name, std::string_view mode)
    {
        std::string item;
        if (mode.empty())
        {
            mailxx::detail::append_sv(item, item_name);
            return item;
        }
        if (item_name.empty())
        {
            mailxx::detail::append_sv(item, mode);
            return item;
        }
        if (iequals_ascii(mode, "FLAGS") && starts_with_ci(item_name, "FLAGS"))
        {
            mailxx::detail::append_sv(item, item_name);
            return item;
        }
        if ((mode.front() == '+' || mode.front() == '-') && iequals_ascii(mode.substr(1), "FLAGS")
            && starts_with_ci(item_name, "FLAGS"))
        {
            mailxx::detail::append_char(item, mode.front());
            mailxx::detail::append_sv(item, item_name);
            return item;
        }
        mailxx::detail::append_sv(item, mode);
        mailxx::detail::append_space(item);
        mailxx::detail::append_sv(item, item_name);
        return item;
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

    static status parse_status_word(std::string_view word)
    {
        const std::string upper = to_upper_ascii(word);
        if (upper == "OK")
            return status::ok;
        if (upper == "NO")
            return status::no;
        if (upper == "BAD")
            return status::bad;
        if (upper == "PREAUTH")
            return status::preauth;
        if (upper == "BYE")
            return status::bye;
        return status::unknown;
    }

    static void apply_status_from_untagged(response& resp, std::string_view line)
    {
        std::string_view rest = ltrim(line.substr(1));
        auto [word, tail] = split_token(rest);
        status st = parse_status_word(word);
        if (st != status::unknown && resp.st == status::unknown)
        {
            resp.st = st;
            resp.text.assign(tail.begin(), tail.end());
        }
    }

    static void apply_status_from_tagged(response& resp, std::string_view line, std::string_view tag)
    {
        std::string_view rest = ltrim(line.substr(tag.size()));
        auto [word, tail] = split_token(rest);
        status st = parse_status_word(word);
        resp.st = st;
        resp.text.assign(tail.begin(), tail.end());
    }

    static void handle_line(response& resp, const std::string& line, std::string_view tag)
    {
        if (!tag.empty() && is_tagged_line(line, tag))
        {
            resp.tagged_lines.push_back(line);
            apply_status_from_tagged(resp, line, tag);
            return;
        }

        if (!line.empty() && line[0] == '*')
        {
            resp.untagged_lines.push_back(line);
            apply_status_from_untagged(resp, line);
            return;
        }

        if (!line.empty() && line[0] == '+')
        {
            resp.continuation.push_back(line);
            if (resp.st == status::unknown && resp.text.empty())
            {
                std::string_view rest = ltrim(line.substr(1));
                resp.text.assign(rest.begin(), rest.end());
            }
            return;
        }

        resp.untagged_lines.push_back(line);
    }

    result<response> finalize_response(response&& resp, std::string_view command)
    {
        if (resp.st == status::no)
        {
            return imap_fail<response>(
                error_kind::tagged_no,
                "IMAP tagged NO.",
                resp.tag,
                command,
                tagged_line_or_text(resp),
                resp);
        }
        if (resp.st == status::bad)
        {
            return imap_fail<response>(
                error_kind::tagged_bad,
                "IMAP tagged BAD.",
                resp.tag,
                command,
                tagged_line_or_text(resp),
                resp);
        }
        if (resp.st == status::unknown)
        {
            return imap_fail<response>(
                error_kind::parse,
                "IMAP parse error.",
                resp.tag,
                command,
                tagged_line_or_text(resp),
                resp);
        }
        return mailxx::ok(std::move(resp));
    }

    // Best-effort mapping of FETCH literals to untagged lines by appearance.
    static std::string select_fetch_literal(const response& resp, std::string_view marker)
    {
        if (resp.literals.size() == 1)
            return resp.literals.front();
        if (resp.literals.empty())
            return {};

        const std::string marker_upper = to_upper_ascii(marker);
        std::size_t literal_index = 0;
        for (const auto& line : resp.untagged_lines)
        {
            const literal_suffix literal = parse_literal_suffix(line);
            if (literal.state != literal_suffix_state::ok)
                continue;

            std::string upper_line = to_upper_ascii(line);
            if (upper_line.find(marker_upper) != std::string::npos)
            {
                if (literal_index < resp.literals.size())
                    return resp.literals[literal_index];
                return {};
            }

            ++literal_index;
            if (literal_index >= resp.literals.size())
                break;
        }

        return {};
    }

    void parse_capabilities(const response& resp)
    {
        capabilities_.reset();
        for (const auto& line : resp.untagged_lines)
            parse_capability_line(capabilities_, line);
        for (const auto& line : resp.tagged_lines)
            parse_capability_line(capabilities_, line);
    }

    auth_method resolve_auth_method() const
    {
        if (has_auth_mechanism("XOAUTH2"))
            return auth_method::xoauth2;
        if (has_auth_mechanism("PLAIN"))
            return auth_method::plain;
        return auth_method::login;
    }

    bool has_capability(std::string_view name) const
    {
        if (!capabilities_known_)
            return false;
        const std::string key = to_upper_ascii(name);
        for (const auto& token : capabilities_.raw_tokens)
        {
            if (token == key)
                return true;
        }
        return false;
    }

    [[nodiscard]] static bool is_imap_atom(std::string_view value)
    {
        if (value.empty())
            return false;
        for (const unsigned char ch : value)
        {
            const bool letter = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z');
            const bool digit = ch >= '0' && ch <= '9';
            if (!letter && !digit && ch != '-')
                return false;
        }
        return true;
    }

    [[nodiscard]] mailbox_encoding name_encoding() const
    {
        return utf8_accept_ ? mailbox_encoding::utf8 : mailbox_encoding::modified_utf7;
    }

    [[nodiscard]] result<std::string> quoted_mailbox(std::string_view mailbox) const
    {
        return encode_mailbox_name(mailbox, name_encoding());
    }

    [[nodiscard]] static std::string join_fetch_text(const response& resp)
    {
        std::string text;
        bool continuation = false;
        for (const auto& line : resp.untagged_lines)
        {
            if (!text.empty() && !continuation)
                text.push_back(' ');
            text.append(line);
            continuation = parse_literal_suffix(line).state == literal_suffix_state::ok;
        }
        return text;
    }

    static void note_vanished(const response& resp, mailbox_stat& stat)
    {
        for (const auto& line : resp.untagged_lines)
        {
            auto parsed = parse_vanished(line);
            if (!parsed)
                continue;
            for (const uid_range& range : parsed->ranges)
                stat.vanished.emplace_back(range.first, range.last);
        }
    }

    awaitable<result<response>> uid_fetch_items(std::uint32_t uid, std::string_view item)
    {
        std::string cmd;
        mailxx::detail::append_sv(cmd, "UID FETCH");
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_uint(cmd, uid);
        mailxx::detail::append_sv(cmd, " (");
        mailxx::detail::append_sv(cmd, item);
        mailxx::detail::append_char(cmd, ')');
        co_return co_await command_impl(cmd);
    }

    awaitable<result<std::pair<response, std::vector<mailbox_folder>>>> list_mailboxes(
        std::string_view verb, std::string_view reference, std::string_view pattern)
    {
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(reference, "reference"));
        MAILXX_CO_TRY_VOID(mailxx::detail::ensure_no_crlf_or_nul(pattern, "pattern"));
        std::string ref;
        std::string pat;
        MAILXX_CO_TRY_ASSIGN(ref, quoted_mailbox(reference));
        MAILXX_CO_TRY_ASSIGN(pat, quoted_mailbox(pattern));
        std::string cmd;
        mailxx::detail::append_sv(cmd, verb);
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, ref);
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, pat);
        response resp;
        MAILXX_CO_TRY_ASSIGN(resp, co_await command_impl(cmd));
        std::vector<mailbox_folder> folders;
        for (const auto& line : resp.untagged_lines)
        {
            mailbox_folder folder;
            if (!parse_list_line(line, folder))
                continue;
            if (!detail::iequals_ascii(verb, "LIST") && !detail::iequals_ascii(verb, "LSUB"))
                continue;
            std::string decoded;
            MAILXX_CO_TRY_ASSIGN(decoded, decode_mailbox_name(folder.name, name_encoding()));
            folder.name = std::move(decoded);
            folders.push_back(std::move(folder));
        }
        co_return mailxx::ok(std::make_pair(std::move(resp), std::move(folders)));
    }

    awaitable<result<response>> mailbox_command(std::string_view verb, std::string_view mailbox)
    {
        std::string box;
        MAILXX_CO_TRY_ASSIGN(box, quoted_mailbox(mailbox));
        std::string cmd;
        mailxx::detail::append_sv(cmd, verb);
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, box);
        co_return co_await command_impl(cmd);
    }

    void note_enabled(std::string_view capability)
    {
        if (to_upper_ascii(capability) == "CONDSTORE")
            condstore_enabled_ = true;
        else if (to_upper_ascii(capability) == "QRESYNC")
        {
            condstore_enabled_ = true;
            qresync_enabled_ = true;
        }
        else if (to_upper_ascii(capability) == "UTF8=ACCEPT")
            utf8_accept_ = true;
    }

    void reset_selection() noexcept
    {
        uid_validity_.reset();
        highest_modseq_.reset();
    }

    void note_modseq(const response& resp)
    {
        // Only OK response codes belong to the selected mailbox. A STATUS
        // response can contain HIGHESTMODSEQ for an unrelated mailbox.
        const auto scan = [this](std::string_view text)
        {
            text = ltrim(text);
            if (!text.starts_with('['))
                return;
            const auto end = text.find(']');
            if (end == text.npos)
                return;
            auto [key, rest] = split_token(text.substr(1, end - 1));
            if (detail::iequals_ascii(key, "NOMODSEQ"))
                highest_modseq_.reset();
            if (!detail::iequals_ascii(key, "HIGHESTMODSEQ"))
                return;
            rest = ltrim(rest);
            if (rest.empty())
                return;
            std::uint64_t value = 0;
            const auto [ptr, ec] = std::from_chars(rest.data(), rest.data() + rest.size(), value);
            if (ec == std::errc{} && ptr == rest.data() + rest.size())
                highest_modseq_ = value;
        };
        for (const auto& line : resp.untagged_lines)
            if (auto tail = detail::untagged_tail(line, "OK"))
                scan(*tail);
        scan(resp.text);
    }

    bool has_auth_mechanism(std::string_view mechanism) const
    {
        const std::string key = to_upper_ascii(mechanism);
        for (const auto& mech : capabilities_.auth_mechanisms)
        {
            if (mech == key)
                return true;
        }
        return false;
    }

    static void parse_capability_line(capabilities_cache& caps, std::string_view line)
    {
        auto pos = line.find("CAPABILITY");
        if (pos == std::string_view::npos)
            return;
        std::string_view rest = line.substr(pos + std::string_view("CAPABILITY").size());
        rest = ltrim(rest);

        bool sasl_list = false;
        while (!rest.empty())
        {
            auto [token, remaining] = split_token(rest);
            if (token.empty())
                break;

            token = normalize_capability_token(token);
            if (token.empty())
            {
                rest = remaining;
                continue;
            }

            caps.raw_tokens.push_back(to_upper_ascii(token));

            if (iequals_ascii(token, "SASL-IR"))
                caps.sasl_ir = true;

            if (starts_with_ci(token, "AUTH="))
            {
                std::string_view mech = token.substr(5);
                add_auth_mechanism(caps, mech);
            }
            else if (starts_with_ci(token, "SASL="))
            {
                std::string_view list = token.substr(5);
                add_auth_mechanisms_from_list(caps, list);
            }
            else if (iequals_ascii(token, "SASL"))
            {
                sasl_list = true;
            }
            else if (sasl_list)
            {
                if (!iequals_ascii(token, "SASL-IR"))
                    add_auth_mechanism(caps, token);
            }

            rest = remaining;
        }
    }

    static void add_auth_mechanism(capabilities_cache& caps, std::string_view mechanism)
    {
        mechanism = normalize_capability_token(mechanism);
        if (mechanism.empty())
            return;
        std::string upper = to_upper_ascii(mechanism);
        for (const auto& existing : caps.auth_mechanisms)
        {
            if (existing == upper)
                return;
        }
        caps.auth_mechanisms.push_back(std::move(upper));
    }

    static void add_auth_mechanisms_from_list(capabilities_cache& caps, std::string_view list)
    {
        while (!list.empty())
        {
            auto pos = list.find(',');
            std::string_view token = pos == std::string_view::npos ? list : list.substr(0, pos);
            add_auth_mechanism(caps, token);
            if (pos == std::string_view::npos)
                break;
            list.remove_prefix(pos + 1);
        }
    }

    static std::string_view normalize_capability_token(std::string_view token)
    {
        token = ltrim(token);
        while (!token.empty() && (token.front() == '[' || token.front() == '('))
            token.remove_prefix(1);
        while (!token.empty() && (token.back() == ']' || token.back() == ')'))
            token.remove_suffix(1);
        return token;
    }

    struct literal_expectation
    {
        std::size_t length = 0;
        std::size_t ceiling = 0;
    };

    result_void note_uid_validity(const response& resp)
    {
        std::optional<std::uint32_t> announced;
        for (const auto& line : resp.untagged_lines)
        {
            std::uint32_t value = 0;
            if (!parse_uidvalidity(line, value))
                continue;
            if (announced && *announced != value)
            {
                return mailxx::fail<void>(
                    mailxx::errc::imap_invalid_state,
                    "IMAP UIDVALIDITY conflict.");
            }
            announced = value;
        }
        if (!announced)
            return mailxx::ok();
        if (uid_validity_ && *uid_validity_ != *announced)
        {
            return mailxx::fail<void>(
                mailxx::errc::imap_invalid_state,
                "IMAP UIDVALIDITY changed.");
        }
        if (!uid_validity_)
            uid_validity_ = announced;
        return mailxx::ok();
    }

    void break_session()
    {
        session_broken_ = true;
        reset_selection();
        if (!dialog_)
            return;
        mailxx::asio::error_code ec;
        dialog_->stream().lowest_layer().close(ec);
        dialog_.reset();
    }

    executor_type executor_;
    options options_;
    mailxx::detail::async_mutex mutex_;
    std::optional<dialog_type> dialog_;
    std::string remote_host_;
    std::uint64_t tag_counter_{0};
    bool session_broken_{false};
    std::optional<std::uint32_t> uid_validity_;
    std::optional<literal_expectation> literal_guard_;
    capabilities_cache capabilities_;
    bool capabilities_known_{false};
    bool condstore_enabled_{false};
    bool qresync_enabled_{false};
    bool utf8_accept_{false};
    std::optional<std::uint64_t> highest_modseq_;
    std::optional<bool> literal_plus_;

    void update_literal_plus(const response& resp)
    {
        bool found_caps = false;
        bool has_literal_plus = false;
        for (const auto& line : resp.untagged_lines)
        {
            if (line_has_capability(line, found_caps))
                has_literal_plus = true;
        }
        for (const auto& line : resp.tagged_lines)
        {
            if (line_has_capability(line, found_caps))
                has_literal_plus = true;
        }
        if (found_caps)
            literal_plus_ = has_literal_plus;
    }

    void update_literal_plus_from_line(std::string_view line)
    {
        bool found_caps = false;
        bool has_literal_plus = line_has_capability(line, found_caps);
        if (found_caps)
            literal_plus_ = has_literal_plus;
    }

    static bool line_has_capability(std::string_view line, bool& found_caps)
    {
        auto pos = line.find("CAPABILITY");
        if (pos == std::string_view::npos)
            return false;
        found_caps = true;
        std::string_view rest = line.substr(pos + std::string_view("CAPABILITY").size());
        rest = ltrim(rest);
        while (!rest.empty())
        {
            auto [token, remaining] = split_token(rest);
            if (token.empty())
                break;
            if (token_has_literal_plus(token))
                return true;
            rest = remaining;
        }
        return false;
    }

    static bool token_has_literal_plus(std::string_view token)
    {
        token = normalize_capability_token(token);
        return iequals_ascii(token, "LITERAL+");
    }
};

} // namespace mailxx::imap
