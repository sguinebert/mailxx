/*

fetch_tree.hpp
---------------

Copyright (C) 2026, Sylvain Guinebert (github.com/sguinebert).

Distributed under the MIT license, see the accompanying file LICENSE or
copy at https://opensource.org/licenses/MIT.

*/


#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace mailxx::imap
{

struct address
{
    std::optional<std::string> name;
    std::optional<std::string> adl;
    std::optional<std::string> mailbox;
    std::optional<std::string> host;
};

struct envelope
{
    std::optional<std::string> date;
    std::optional<std::string> subject;
    std::vector<address> from;
    std::vector<address> sender;
    std::vector<address> reply_to;
    std::vector<address> to;
    std::vector<address> cc;
    std::vector<address> bcc;
    std::optional<std::string> in_reply_to;
    std::optional<std::string> message_id;
};

struct body_field
{
    std::string media_type;
    std::string subtype;
    std::vector<std::pair<std::string, std::string>> parameters;
    std::optional<std::string> content_id;
    std::optional<std::string> description;
    std::string transfer_encoding;
    std::uint32_t size = 0;
    std::optional<std::uint32_t> line_count;
    std::optional<std::string> disposition;
    std::vector<body_field> parts;
};

namespace fetch_detail
{

// Parenthesized IMAP list scanner for ENVELOPE and BODYSTRUCTURE.
// A `{n}` or `{n+}` string takes the next supplied literal when its size matches.
// A bare `{` that is not that suffix still fails the parse.
struct fetch_scan
{
    std::string_view text;
    std::size_t i = 0;
    bool ok = true;
    std::span<const std::string> literals{};
    std::size_t literal_index = 0;

    [[nodiscard]] static bool is_space(char ch)
    {
        return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
    }

    [[nodiscard]] static bool is_delim(char ch)
    {
        return is_space(ch) || ch == '(' || ch == ')';
    }

    [[nodiscard]] static char upper_ascii(char ch)
    {
        if (ch >= 'a' && ch <= 'z')
            return static_cast<char>(ch - ('a' - 'A'));
        return ch;
    }

    [[nodiscard]] static bool iequals(std::string_view a, std::string_view b)
    {
        if (a.size() != b.size())
            return false;
        for (std::size_t n = 0; n < a.size(); ++n)
        {
            if (upper_ascii(a[n]) != upper_ascii(b[n]))
                return false;
        }
        return true;
    }

    void skip()
    {
        while (i < text.size() && is_space(text[i]))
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

    [[nodiscard]] bool looking_at_nil() const
    {
        std::size_t j = i;
        while (j < text.size() && is_space(text[j]))
            ++j;
        if (j + 3 > text.size())
            return false;
        if (upper_ascii(text[j]) != 'N' || upper_ascii(text[j + 1]) != 'I' || upper_ascii(text[j + 2]) != 'L')
            return false;
        if (j + 3 < text.size() && !is_delim(text[j + 3]))
            return false;
        return true;
    }

    [[nodiscard]] bool take_nil()
    {
        skip();
        if (!looking_at_nil())
            return false;
        i += 3;
        return true;
    }

    void reject_literal()
    {
        ok = false;
    }

    [[nodiscard]] std::optional<std::string> take_literal()
    {
        skip();
        if (i >= text.size() || text[i] != '{')
        {
            ok = false;
            return std::nullopt;
        }
        ++i;
        if (i >= text.size() || text[i] < '0' || text[i] > '9')
        {
            ok = false;
            return std::nullopt;
        }
        std::size_t size = 0;
        while (i < text.size() && text[i] >= '0' && text[i] <= '9')
        {
            const std::size_t digit = static_cast<std::size_t>(text[i] - '0');
            if (size > (static_cast<std::size_t>(-1) - digit) / 10u)
            {
                ok = false;
                return std::nullopt;
            }
            size = size * 10u + digit;
            ++i;
        }
        if (i < text.size() && text[i] == '+')
            ++i;
        if (i >= text.size() || text[i] != '}')
        {
            ok = false;
            return std::nullopt;
        }
        ++i;
        if (literal_index >= literals.size() || literals[literal_index].size() != size)
        {
            ok = false;
            return std::nullopt;
        }
        return literals[literal_index++];
    }

    [[nodiscard]] std::optional<std::string> quoted()
    {
        skip();
        if (i < text.size() && text[i] == '{')
            return take_literal();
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

    // NIL becomes nullopt. A quoted string, including "", is a value.
    bool nstring(std::optional<std::string>& out)
    {
        skip();
        if (i >= text.size())
        {
            ok = false;
            return false;
        }
        if (text[i] == '{')
        {
            auto value = take_literal();
            if (!value)
                return false;
            out = std::move(*value);
            return true;
        }
        if (take_nil())
        {
            out.reset();
            return true;
        }
        auto value = quoted();
        if (!value)
            return false;
        out = std::move(*value);
        return true;
    }

    [[nodiscard]] bool peek_number()
    {
        skip();
        return i < text.size() && text[i] >= '0' && text[i] <= '9';
    }

    [[nodiscard]] std::optional<std::uint32_t> u32()
    {
        skip();
        if (i >= text.size() || text[i] < '0' || text[i] > '9')
        {
            ok = false;
            return std::nullopt;
        }
        std::uint64_t value = 0;
        constexpr std::uint64_t limit = 0xffffffffull;
        while (i < text.size() && text[i] >= '0' && text[i] <= '9')
        {
            const std::uint64_t digit = static_cast<std::uint64_t>(text[i] - '0');
            if (value > (limit - digit) / 10u)
            {
                ok = false;
                return std::nullopt;
            }
            value = value * 10u + digit;
            ++i;
        }
        if (i < text.size() && !is_delim(text[i]))
        {
            ok = false;
            return std::nullopt;
        }
        return static_cast<std::uint32_t>(value);
    }

    bool skip_group()
    {
        if (!take('('))
            return false;
        int depth = 1;
        while (depth > 0)
        {
            if (i >= text.size())
            {
                ok = false;
                return false;
            }
            const char ch = text[i];
            if (ch == '"')
            {
                if (!quoted())
                    return false;
                continue;
            }
            if (ch == '{')
            {
                if (!take_literal())
                    return false;
                continue;
            }
            ++i;
            if (ch == '(')
                ++depth;
            else if (ch == ')')
                --depth;
        }
        return ok;
    }

    bool skip_number()
    {
        skip();
        if (i >= text.size() || text[i] < '0' || text[i] > '9')
        {
            ok = false;
            return false;
        }
        while (i < text.size() && text[i] >= '0' && text[i] <= '9')
            ++i;
        if (i < text.size() && !is_delim(text[i]))
        {
            ok = false;
            return false;
        }
        return true;
    }

    bool skip_value()
    {
        skip();
        if (i >= text.size())
        {
            ok = false;
            return false;
        }
        const char ch = text[i];
        if (ch == '"')
            return quoted().has_value();
        if (ch == '{')
            return take_literal().has_value();
        if (ch == '(')
            return skip_group();
        if (take_nil())
            return true;
        if (ch >= '0' && ch <= '9')
            return skip_number();
        const std::size_t begin = i;
        while (i < text.size())
        {
            const char cur = text[i];
            if (is_delim(cur) || cur == '"')
                break;
            if (cur == '{')
            {
                reject_literal();
                return false;
            }
            ++i;
        }
        if (begin == i)
        {
            ok = false;
            return false;
        }
        return true;
    }

    bool skip_rest_and_close()
    {
        skip();
        while (ok && i < text.size() && !peek(')'))
        {
            if (!skip_value())
                return false;
            skip();
        }
        return take(')');
    }

    // True when keyword is a whole atom followed by '('. Quotes and `{` are honored.
    bool seek_keyword(std::string_view keyword)
    {
        while (ok && i < text.size())
        {
            skip();
            if (i >= text.size())
                return false;
            const char ch = text[i];
            if (ch == '"')
            {
                if (!quoted())
                    return false;
                continue;
            }
            if (ch == '{')
            {
                if (!take_literal())
                    return false;
                continue;
            }
            if (ch == '(' || ch == ')')
            {
                ++i;
                continue;
            }
            const std::size_t begin = i;
            while (i < text.size())
            {
                const char cur = text[i];
                if (is_delim(cur) || cur == '"')
                    break;
                if (cur == '{')
                {
                    reject_literal();
                    return false;
                }
                ++i;
            }
            if (begin == i)
            {
                ok = false;
                return false;
            }
            const std::string_view atom = text.substr(begin, i - begin);
            if (!iequals(atom, keyword))
                continue;
            skip();
            if (i < text.size() && text[i] == '(')
                return true;
        }
        return false;
    }

    bool address_list(std::vector<address>& out)
    {
        out.clear();
        skip();
        if (i < text.size() && text[i] == '{')
        {
            reject_literal();
            return false;
        }
        if (take_nil())
            return true;
        if (!take('('))
            return false;
        if (!peek('('))
        {
            ok = false;
            return false;
        }
        while (ok && peek('('))
        {
            address item;
            if (!take('('))
                return false;
            if (!nstring(item.name) || !nstring(item.adl) || !nstring(item.mailbox) || !nstring(item.host))
                return false;
            if (!take(')'))
                return false;
            out.push_back(std::move(item));
        }
        return take(')');
    }

    bool param_list(std::vector<std::pair<std::string, std::string>>& out)
    {
        skip();
        if (i < text.size() && text[i] == '{')
        {
            reject_literal();
            return false;
        }
        if (take_nil())
            return true;
        if (!take('('))
            return false;
        while (ok && !peek(')'))
        {
            auto key = quoted();
            auto value = quoted();
            if (!key || !value)
                return false;
            out.emplace_back(std::move(*key), std::move(*value));
        }
        return take(')');
    }

    bool parse_disposition(std::optional<std::string>& out)
    {
        skip();
        if (i < text.size() && text[i] == '{')
        {
            reject_literal();
            return false;
        }
        if (take_nil())
        {
            out.reset();
            return true;
        }
        if (!take('('))
            return false;
        auto kind = quoted();
        if (!kind)
            return false;
        std::vector<std::pair<std::string, std::string>> ignored;
        if (!param_list(ignored) || !take(')'))
            return false;
        out = std::move(*kind);
        return true;
    }

    // body-ext-1part begins with md5, then disposition. Missing extensions are allowed.
    bool parse_one_part_extensions(std::optional<std::string>& disposition)
    {
        skip();
        if (peek(')'))
            return take(')');
        if (peek('"') || looking_at_nil())
        {
            std::optional<std::string> md5;
            if (!nstring(md5))
                return false;
            (void)md5;
        }
        else if (peek('('))
        {
            if (!parse_disposition(disposition))
                return false;
            return skip_rest_and_close();
        }
        else
            return skip_rest_and_close();

        skip();
        if (peek(')'))
            return take(')');
        if (peek('(') || looking_at_nil())
        {
            if (!parse_disposition(disposition))
                return false;
        }
        return skip_rest_and_close();
    }

    [[nodiscard]] std::optional<envelope> parse_envelope_value()
    {
        if (!take('('))
            return std::nullopt;
        envelope env;
        if (!nstring(env.date) || !nstring(env.subject))
            return std::nullopt;
        if (!address_list(env.from) || !address_list(env.sender) || !address_list(env.reply_to)
            || !address_list(env.to) || !address_list(env.cc) || !address_list(env.bcc))
            return std::nullopt;
        if (!nstring(env.in_reply_to) || !nstring(env.message_id) || !take(')'))
            return std::nullopt;
        return env;
    }

    [[nodiscard]] std::optional<body_field> parse_body()
    {
        if (!take('('))
            return std::nullopt;
        skip();
        if (peek('('))
            return parse_multipart();
        if (peek('"') || (i < text.size() && text[i] == '{'))
            return parse_single();
        ok = false;
        return std::nullopt;
    }

    [[nodiscard]] std::optional<body_field> parse_multipart()
    {
        body_field field;
        field.media_type = "MULTIPART";
        while (ok && peek('('))
        {
            auto part = parse_body();
            if (!part)
                return std::nullopt;
            field.parts.push_back(std::move(*part));
        }
        if (!ok || field.parts.empty())
            return std::nullopt;
        auto subtype = quoted();
        if (!subtype)
            return std::nullopt;
        field.subtype = std::move(*subtype);
        skip();
        if (peek(')'))
        {
            if (!take(')'))
                return std::nullopt;
            return field;
        }
        if (!param_list(field.parameters))
            return std::nullopt;
        skip();
        if (peek(')'))
        {
            if (!take(')'))
                return std::nullopt;
            return field;
        }
        if (peek('(') || looking_at_nil())
        {
            if (!parse_disposition(field.disposition))
                return std::nullopt;
        }
        if (!skip_rest_and_close())
            return std::nullopt;
        return field;
    }

    [[nodiscard]] std::optional<body_field> parse_single()
    {
        body_field field;
        auto media = quoted();
        auto subtype = quoted();
        if (!media || !subtype)
            return std::nullopt;
        field.media_type = std::move(*media);
        field.subtype = std::move(*subtype);
        if (!param_list(field.parameters) || !nstring(field.content_id) || !nstring(field.description))
            return std::nullopt;
        auto encoding = quoted();
        auto size = u32();
        if (!encoding || !size)
            return std::nullopt;
        field.transfer_encoding = std::move(*encoding);
        field.size = *size;

        // MESSAGE/RFC822 carries an envelope, a nested body, then a line count.
        if (iequals(field.media_type, "MESSAGE") && iequals(field.subtype, "RFC822"))
        {
            if (!skip_group())
                return std::nullopt;
            auto nested = parse_body();
            if (!nested)
                return std::nullopt;
            field.parts.push_back(std::move(*nested));
            auto lines = u32();
            if (!lines)
                return std::nullopt;
            field.line_count = *lines;
        }
        else if (peek_number())
        {
            auto lines = u32();
            if (!lines)
                return std::nullopt;
            field.line_count = *lines;
        }

        if (!parse_one_part_extensions(field.disposition))
            return std::nullopt;
        return field;
    }
};

} // namespace fetch_detail

[[nodiscard]] inline std::optional<envelope> parse_envelope(std::string_view text,
    std::span<const std::string> literals)
{
    fetch_detail::fetch_scan scan{text};
    scan.literals = literals;
    scan.skip();
    if (scan.peek('('))
    {
        auto parsed = scan.parse_envelope_value();
        scan.skip();
        if (!parsed || !scan.ok || scan.i != scan.text.size())
            return std::nullopt;
        return parsed;
    }
    if (!scan.seek_keyword("ENVELOPE"))
        return std::nullopt;
    auto parsed = scan.parse_envelope_value();
    if (!parsed || !scan.ok)
        return std::nullopt;
    return parsed;
}

[[nodiscard]] inline std::optional<envelope> parse_envelope(std::string_view text)
{
    return parse_envelope(text, {});
}

[[nodiscard]] inline std::optional<body_field> parse_bodystructure(std::string_view text,
    std::span<const std::string> literals)
{
    fetch_detail::fetch_scan scan{text};
    scan.literals = literals;
    scan.skip();
    if (scan.peek('('))
    {
        auto parsed = scan.parse_body();
        scan.skip();
        if (!parsed || !scan.ok || scan.i != scan.text.size())
            return std::nullopt;
        return parsed;
    }
    if (!scan.seek_keyword("BODYSTRUCTURE"))
        return std::nullopt;
    auto parsed = scan.parse_body();
    if (!parsed || !scan.ok)
        return std::nullopt;
    return parsed;
}

[[nodiscard]] inline std::optional<body_field> parse_bodystructure(std::string_view text)
{
    return parse_bodystructure(text, {});
}

} // namespace mailxx::imap
