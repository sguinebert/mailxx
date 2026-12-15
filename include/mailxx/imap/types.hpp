#pragma once

#include <chrono>
#include <charconv>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>
#include <optional>
#include <utility>
#include <cstddef>
#include <system_error>
#include <mailxx/codec/codec.hpp>
#include <mailxx/detail/secure_clear.hpp>
#include <mailxx/detail/append.hpp>
#include <mailxx/detail/result.hpp>
#include <mailxx/detail/sanitize.hpp>
#include <mailxx/detail/timeout_config.hpp>
#include <mailxx/imap/utf7.hpp>
#include <mailxx/net/dialog.hpp>
#include <mailxx/net/tls_options.hpp>
#include <mailxx/net/upgradable_stream.hpp>

namespace mailxx::imap
{

enum class status
{
    ok,
    no,
    bad,
    preauth,
    bye,
    unknown
};

enum class auth_method
{
    login,
    plain,
    xoauth2,
    auto_detect
};

struct credentials
{
    std::string username;
    std::string secret; // password or bearer token

    void clear() noexcept
    {
        mailxx::detail::secure_clear(secret);
    }
};

struct body_span
{
    std::uint64_t offset = 0;
    std::uint64_t length = 0;
};

[[nodiscard]] inline result<std::string> to_astring(std::string_view text)
{
    MAILXX_TRY(mailxx::detail::ensure_no_crlf_or_nul(text, "astring"));
    std::string escaped = mailxx::codec::escape_string(std::string(text), "\"\\");
    return mailxx::ok(mailxx::codec::surround_string(escaped));
}

[[nodiscard]] inline result<std::string> to_mailbox(std::string_view utf8_mailbox)
{
    auto encoded = mailxx::encode_modified_utf7(utf8_mailbox);
    if (!encoded)
        return mailxx::fail<std::string>(std::move(encoded).error());
    return to_astring(*encoded);
}

struct mailbox_stat
{
    std::uint32_t messages_no = 0;
    std::uint32_t recent = 0;
    std::uint32_t unseen = 0;
    std::uint32_t uid_next = 0;
    std::uint32_t uid_validity = 0;
    std::optional<std::uint64_t> highest_modseq;
    std::vector<std::pair<std::uint32_t, std::uint32_t>> vanished;
};

struct mailbox_folder
{
    std::string name;
    char delimiter = '/';
    std::vector<std::string> attributes;
};

namespace detail
{
    [[nodiscard]] inline std::string_view ltrim(std::string_view text)
    {
        while (!text.empty() && text.front() == ' ')
            text.remove_prefix(1);
        return text;
    }

    [[nodiscard]] inline bool iequals_ascii(std::string_view a, std::string_view b)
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

    [[nodiscard]] inline std::pair<std::string_view, std::string_view> split_token(std::string_view text)
    {
        text = ltrim(text);
        auto pos = text.find(' ');
        if (pos == std::string_view::npos)
            return {text, std::string_view{}};
        return {text.substr(0, pos), ltrim(text.substr(pos + 1))};
    }

    [[nodiscard]] inline bool parse_uint32(std::string_view token, std::uint32_t& out)
    {
        if (token.empty())
            return false;
        std::uint32_t value = 0;
        auto [ptr, ec] = std::from_chars(token.data(), token.data() + token.size(), value);
        if (ec != std::errc{} || ptr != token.data() + token.size())
            return false;
        out = value;
        return true;
    }

    [[nodiscard]] inline result<std::string> build_append_command(std::string_view mailbox, std::size_t size,
        std::string_view flags, std::string_view date_time, bool literal_plus, bool utf8_mailbox = false)
    {
        MAILXX_TRY(mailxx::detail::ensure_no_crlf_or_nul(mailbox, "mailbox"));
        MAILXX_TRY(mailxx::detail::ensure_no_crlf_or_nul(flags, "flags"));
        MAILXX_TRY(mailxx::detail::ensure_no_crlf_or_nul(date_time, "date_time"));

        std::string mailbox_q;
        if (utf8_mailbox)
            MAILXX_TRY_ASSIGN(mailbox_q, mailxx::imap::to_astring(mailbox));
        else
            MAILXX_TRY_ASSIGN(mailbox_q, mailxx::imap::to_mailbox(mailbox));
        std::string cmd;
        mailxx::detail::append_sv(cmd, "APPEND");
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_sv(cmd, mailbox_q);
        if (!flags.empty())
        {
            mailxx::detail::append_space(cmd);
            mailxx::detail::append_sv(cmd, flags);
        }
        if (!date_time.empty())
        {
            std::string dt;
            MAILXX_TRY_ASSIGN(dt, mailxx::imap::to_astring(date_time));
            mailxx::detail::append_space(cmd);
            mailxx::detail::append_sv(cmd, dt);
        }
        mailxx::detail::append_space(cmd);
        mailxx::detail::append_char(cmd, '{');
        mailxx::detail::append_uint(cmd, static_cast<std::uint64_t>(size));
        if (literal_plus)
            mailxx::detail::append_char(cmd, '+');
        mailxx::detail::append_char(cmd, '}');
        return mailxx::ok(std::move(cmd));
    }

    [[nodiscard]] inline std::optional<std::string_view> untagged_tail(std::string_view line, std::string_view keyword)
    {
        line = ltrim(line);
        auto [star, rest] = split_token(line);
        if (star != "*")
            return std::nullopt;
        auto [word, tail] = split_token(rest);
        if (!iequals_ascii(word, keyword))
            return std::nullopt;
        return tail;
    }

    struct list_scan
    {
        std::string_view text;
        std::size_t i = 0;
        bool ok = true;

        void skip()
        {
            while (i < text.size() && text[i] == ' ')
                ++i;
        }

        [[nodiscard]] bool peek(char ch)
        {
            skip();
            return i < text.size() && text[i] == ch;
        }

        bool take(char ch)
        {
            if (!peek(ch))
            {
                ok = false;
                return false;
            }
            ++i;
            return true;
        }

        [[nodiscard]] bool take_nil()
        {
            skip();
            if (i + 3 > text.size())
                return false;
            const auto up = [](char ch)
            {
                return (ch >= 'a' && ch <= 'z') ? static_cast<char>(ch - 'a' + 'A') : ch;
            };
            if (up(text[i]) != 'N' || up(text[i + 1]) != 'I' || up(text[i + 2]) != 'L')
                return false;
            if (i + 3 < text.size())
            {
                const char next = text[i + 3];
                if (next != ' ' && next != '(' && next != ')')
                    return false;
            }
            i += 3;
            return true;
        }

        [[nodiscard]] std::optional<std::string> quoted()
        {
            if (!take('"'))
                return std::nullopt;
            std::string out;
            while (i < text.size())
            {
                const char ch = text[i++];
                if (ch == '\\')
                {
                    if (i >= text.size())
                    {
                        ok = false;
                        return std::nullopt;
                    }
                    out.push_back(text[i++]);
                }
                else if (ch == '"')
                    return out;
                else
                    out.push_back(ch);
            }
            ok = false;
            return std::nullopt;
        }

        [[nodiscard]] std::optional<std::string> atom_or_quoted()
        {
            skip();
            if (i < text.size() && text[i] == '"')
                return quoted();
            const std::size_t begin = i;
            while (i < text.size())
            {
                const char ch = text[i];
                if (ch == ' ' || ch == '(' || ch == ')')
                    break;
                ++i;
            }
            if (begin == i)
            {
                ok = false;
                return std::nullopt;
            }
            return std::string(text.substr(begin, i - begin));
        }

        [[nodiscard]] std::optional<std::uint32_t> nz_number()
        {
            skip();
            if (i >= text.size() || text[i] < '0' || text[i] > '9')
            {
                ok = false;
                return std::nullopt;
            }
            std::uint64_t value = 0;
            while (i < text.size() && text[i] >= '0' && text[i] <= '9')
            {
                value = value * 10u + static_cast<std::uint64_t>(text[i] - '0');
                if (value > 0xffffffffull)
                {
                    ok = false;
                    return std::nullopt;
                }
                ++i;
            }
            if (value == 0)
            {
                ok = false;
                return std::nullopt;
            }
            return static_cast<std::uint32_t>(value);
        }

        [[nodiscard]] std::optional<std::uint64_t> decimal()
        {
            skip();
            if (i >= text.size() || text[i] < '0' || text[i] > '9')
            {
                ok = false;
                return std::nullopt;
            }
            std::uint64_t value = 0;
            while (i < text.size() && text[i] >= '0' && text[i] <= '9')
            {
                const std::uint64_t digit = static_cast<std::uint64_t>(text[i] - '0');
                if (value > (UINT64_MAX - digit) / 10u)
                {
                    ok = false;
                    return std::nullopt;
                }
                value = value * 10u + digit;
                ++i;
            }
            return value;
        }
    };
} // namespace detail

[[nodiscard]] inline bool parse_exists(std::string_view line, std::uint32_t& out)
{
    line = detail::ltrim(line);
    auto [star, rest] = detail::split_token(line);
    if (star != "*")
        return false;
    auto [num, rest2] = detail::split_token(rest);
    if (!detail::parse_uint32(num, out))
        return false;
    auto [keyword, rest3] = detail::split_token(rest2);
    (void)rest3;
    return detail::iequals_ascii(keyword, "EXISTS");
}

[[nodiscard]] inline bool parse_recent(std::string_view line, std::uint32_t& out)
{
    line = detail::ltrim(line);
    auto [star, rest] = detail::split_token(line);
    if (star != "*")
        return false;
    auto [num, rest2] = detail::split_token(rest);
    if (!detail::parse_uint32(num, out))
        return false;
    auto [keyword, rest3] = detail::split_token(rest2);
    (void)rest3;
    return detail::iequals_ascii(keyword, "RECENT");
}

[[nodiscard]] inline bool parse_ok_item(std::string_view line, std::string_view key, std::uint32_t& out)
{
    line = detail::ltrim(line);
    auto [star, rest] = detail::split_token(line);
    if (star != "*")
        return false;
    auto [ok_word, rest2] = detail::split_token(rest);
    if (!detail::iequals_ascii(ok_word, "OK"))
        return false;
    rest2 = detail::ltrim(rest2);
    if (rest2.empty() || rest2.front() != '[')
        return false;
    auto close = rest2.find(']');
    if (close == std::string_view::npos)
        return false;
    std::string_view inner = rest2.substr(1, close - 1);
    auto [inner_key, inner_rest] = detail::split_token(inner);
    if (!detail::iequals_ascii(inner_key, key))
        return false;
    auto [value_token, ignored] = detail::split_token(inner_rest);
    (void)ignored;
    return detail::parse_uint32(value_token, out);
}

[[nodiscard]] inline bool parse_unseen(std::string_view line, std::uint32_t& out)
{
    return parse_ok_item(line, "UNSEEN", out);
}

[[nodiscard]] inline bool parse_uidnext(std::string_view line, std::uint32_t& out)
{
    return parse_ok_item(line, "UIDNEXT", out);
}

[[nodiscard]] inline bool parse_uidvalidity(std::string_view line, std::uint32_t& out)
{
    return parse_ok_item(line, "UIDVALIDITY", out);
}

inline void parse_mailbox_stat(std::string_view line, mailbox_stat& stat)
{
    std::uint32_t value = 0;
    if (parse_exists(line, value))
    {
        stat.messages_no = value;
        return;
    }
    if (parse_recent(line, value))
    {
        stat.recent = value;
        return;
    }
    if (parse_unseen(line, value))
    {
        stat.unseen = value;
        return;
    }
    if (parse_uidnext(line, value))
    {
        stat.uid_next = value;
        return;
    }
    if (parse_uidvalidity(line, value))
    {
        stat.uid_validity = value;
        return;
    }
}

[[nodiscard]] inline std::vector<std::uint32_t> parse_star_ids(std::string_view line, std::string_view keyword)
{
    std::vector<std::uint32_t> ids;
    auto tail = detail::untagged_tail(line, keyword);
    if (!tail)
        return ids;
    std::string_view rest = detail::ltrim(*tail);
    while (!rest.empty())
    {
        auto [id_token, remaining] = detail::split_token(rest);
        std::uint32_t value = 0;
        if (!detail::parse_uint32(id_token, value))
            break;
        ids.push_back(value);
        rest = remaining;
    }
    return ids;
}

[[nodiscard]] inline std::vector<std::uint32_t> parse_search_ids(std::string_view line)
{
    return parse_star_ids(line, "SEARCH");
}

[[nodiscard]] inline std::vector<std::uint32_t> parse_sort_ids(std::string_view line)
{
    return parse_star_ids(line, "SORT");
}

struct response
{
    std::string tag;
    status st = status::unknown;
    std::string text;
    std::vector<std::string> untagged_lines;
    std::vector<std::string> continuation;
    std::vector<std::string> tagged_lines;
    std::vector<std::string> literals;
};

enum class idle_event_kind
{
    exists,
    expunge,
    fetch,
    other
};

struct idle_event
{
    idle_event_kind kind = idle_event_kind::other;
    std::uint32_t number = 0;
    std::string raw;
};

struct flags_and_body
{
    std::vector<std::string> flags;
    std::string body;
};

[[nodiscard]] inline idle_event parse_idle_event(std::string_view line)
{
    idle_event event;
    event.raw.assign(line.data(), line.size());
    while (!line.empty() && line.front() == ' ')
        line.remove_prefix(1);
    if (!line.empty() && line.front() == '*')
    {
        line.remove_prefix(1);
        while (!line.empty() && line.front() == ' ')
            line.remove_prefix(1);
    }
    std::uint32_t number = 0;
    bool any_digit = false;
    std::size_t index = 0;
    for (; index < line.size(); ++index)
    {
        const unsigned char ch = static_cast<unsigned char>(line[index]);
        if (ch < '0' || ch > '9')
            break;
        any_digit = true;
        number = number * 10u + static_cast<std::uint32_t>(ch - '0');
    }
    if (!any_digit)
        return event;
    event.number = number;
    line.remove_prefix(index);
    while (!line.empty() && line.front() == ' ')
        line.remove_prefix(1);
    std::size_t word_end = 0;
    while (word_end < line.size() && line[word_end] != ' ')
        ++word_end;
    const std::string_view word = line.substr(0, word_end);
    auto same = [](std::string_view text, std::string_view expected)
    {
        if (text.size() != expected.size())
            return false;
        for (std::size_t i = 0; i < text.size(); ++i)
        {
            const unsigned char a = static_cast<unsigned char>(text[i]);
            const unsigned char b = static_cast<unsigned char>(expected[i]);
            const unsigned char folded = (a >= 'a' && a <= 'z') ? static_cast<unsigned char>(a - 'a' + 'A') : a;
            if (folded != b)
                return false;
        }
        return true;
    };
    if (same(word, "EXISTS"))
        event.kind = idle_event_kind::exists;
    else if (same(word, "EXPUNGE"))
        event.kind = idle_event_kind::expunge;
    else if (same(word, "FETCH"))
        event.kind = idle_event_kind::fetch;
    return event;
}

[[nodiscard]] inline std::vector<std::string> parse_fetch_flags(std::string_view line)
{
    const auto flags_pos = line.find("FLAGS");
    if (flags_pos == std::string_view::npos)
        return {};
    const auto open = line.find('(', flags_pos + 5);
    if (open == std::string_view::npos)
        return {};
    int depth = 0;
    std::size_t close = std::string_view::npos;
    for (std::size_t i = open; i < line.size(); ++i)
    {
        if (line[i] == '(')
            ++depth;
        else if (line[i] == ')')
        {
            --depth;
            if (depth == 0)
            {
                close = i;
                break;
            }
        }
    }
    if (close == std::string_view::npos || close <= open)
        return {};
    std::string_view inner = line.substr(open + 1, close - open - 1);
    std::vector<std::string> flags;
    while (!inner.empty())
    {
        while (!inner.empty() && inner.front() == ' ')
            inner.remove_prefix(1);
        if (inner.empty())
            break;
        const auto space = inner.find(' ');
        const std::string_view token = space == std::string_view::npos ? inner : inner.substr(0, space);
        if (!token.empty())
            flags.emplace_back(token);
        if (space == std::string_view::npos)
            break;
        inner.remove_prefix(space + 1);
    }
    return flags;
}

struct quota_resource
{
    std::string name;
    std::uint64_t usage = 0;
    std::uint64_t limit = 0;
};

struct quota
{
    std::string root;
    std::vector<quota_resource> resources;
};

struct namespace_entry
{
    std::string prefix;
    std::optional<std::string> delimiter;
};

struct namespaces
{
    std::vector<namespace_entry> personal;
    std::vector<namespace_entry> other;
    std::vector<namespace_entry> shared;
};

struct thread_node
{
    std::optional<std::uint32_t> id;
    std::vector<thread_node> children;
};

[[nodiscard]] inline std::optional<quota> parse_quota(std::string_view line)
{
    auto tail = detail::untagged_tail(line, "QUOTA");
    if (!tail)
        return std::nullopt;
    detail::list_scan scan{*tail};
    auto root = scan.atom_or_quoted();
    if (!root || !scan.take('('))
        return std::nullopt;
    quota parsed;
    parsed.root = std::move(*root);
    while (scan.ok && !scan.peek(')'))
    {
        auto name = scan.atom_or_quoted();
        auto usage = scan.decimal();
        auto limit = scan.decimal();
        if (!name || !usage || !limit)
            return std::nullopt;
        parsed.resources.push_back(quota_resource{std::move(*name), *usage, *limit});
    }
    if (!scan.take(')'))
        return std::nullopt;
    scan.skip();
    if (!scan.ok || scan.i != scan.text.size())
        return std::nullopt;
    return parsed;
}

[[nodiscard]] inline std::optional<std::vector<namespace_entry>> parse_namespace_section(detail::list_scan& scan)
{
    scan.skip();
    if (scan.take_nil())
        return std::vector<namespace_entry>{};
    if (!scan.take('('))
        return std::nullopt;
    std::vector<namespace_entry> entries;
    while (scan.ok && scan.peek('('))
    {
        if (!scan.take('('))
            return std::nullopt;
        auto prefix = scan.quoted();
        if (!prefix)
            return std::nullopt;
        namespace_entry entry;
        entry.prefix = std::move(*prefix);
        scan.skip();
        if (scan.take_nil())
            entry.delimiter.reset();
        else
        {
            auto delimiter = scan.quoted();
            if (!delimiter)
                return std::nullopt;
            entry.delimiter = std::move(*delimiter);
        }
        int depth = 1;
        while (scan.ok && depth > 0)
        {
            if (scan.i >= scan.text.size())
            {
                scan.ok = false;
                return std::nullopt;
            }
            const char ch = scan.text[scan.i];
            if (ch == '"')
            {
                if (!scan.quoted())
                    return std::nullopt;
                continue;
            }
            ++scan.i;
            if (ch == '(')
                ++depth;
            else if (ch == ')')
                --depth;
        }
        if (!scan.ok || depth != 0)
            return std::nullopt;
        entries.push_back(std::move(entry));
    }
    if (!scan.take(')'))
        return std::nullopt;
    return entries;
}

[[nodiscard]] inline std::optional<namespaces> parse_namespace(std::string_view line)
{
    auto tail = detail::untagged_tail(line, "NAMESPACE");
    if (!tail)
        return std::nullopt;
    detail::list_scan scan{*tail};
    auto personal = parse_namespace_section(scan);
    auto other = personal ? parse_namespace_section(scan) : std::nullopt;
    auto shared = other ? parse_namespace_section(scan) : std::nullopt;
    scan.skip();
    if (!personal || !other || !shared || !scan.ok || scan.i != scan.text.size())
        return std::nullopt;
    return namespaces{std::move(*personal), std::move(*other), std::move(*shared)};
}

[[nodiscard]] inline thread_node parse_thread_list(detail::list_scan& scan)
{
    thread_node node;
    if (!scan.take('('))
        return node;
    scan.skip();
    if (scan.peek('('))
    {
        while (scan.ok && scan.peek('('))
            node.children.push_back(parse_thread_list(scan));
        scan.take(')');
        return node;
    }
    auto id = scan.nz_number();
    if (!id)
        return node;
    node.id = *id;
    thread_node* current = &node;
    while (scan.ok)
    {
        scan.skip();
        if (scan.i >= scan.text.size())
        {
            scan.ok = false;
            break;
        }
        if (scan.text[scan.i] == ')')
            break;
        if (scan.text[scan.i] == '(')
        {
            current->children.push_back(parse_thread_list(scan));
            continue;
        }
        auto next = scan.nz_number();
        if (!next)
            break;
        thread_node child;
        child.id = *next;
        current->children.push_back(std::move(child));
        current = &current->children.back();
    }
    scan.take(')');
    return node;
}

[[nodiscard]] inline std::optional<std::vector<thread_node>> parse_thread(std::string_view line)
{
    auto tail = detail::untagged_tail(line, "THREAD");
    if (!tail)
        return std::nullopt;
    detail::list_scan scan{*tail};
    std::vector<thread_node> threads;
    scan.skip();
    while (scan.ok && scan.i < scan.text.size())
    {
        if (!scan.peek('('))
        {
            scan.ok = false;
            break;
        }
        threads.push_back(parse_thread_list(scan));
    }
    if (!scan.ok)
        return std::nullopt;
    return threads;
}

struct options
{
    std::size_t max_line_length = mailxx::net::DEFAULT_MAX_LINE_LENGTH;
    std::size_t max_literal_size = 64u * 1024u * 1024u;
    std::size_t max_search_results = 10000;
    std::optional<std::chrono::steady_clock::duration> timeout = std::nullopt;
    mailxx::timeout_config timeouts{};
    std::string default_sni;
    bool auto_starttls = false;
    bool allow_cleartext_auth = false;
    bool require_tls_for_auth = true;
    mailxx::net::tls_options tls;
    mailxx::net::tls_mode default_tls_mode = mailxx::net::tls_mode::none;
    bool redact_secrets_in_trace = true;
    bool require_loopback = false;
};

} // namespace mailxx::imap
