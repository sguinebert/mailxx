/*

folder_status.hpp
-----------------

Copyright (C) 2026, Sylvain Guinebert (github.com/sguinebert).

Distributed under the MIT license, see the accompanying file LICENSE or
copy at https://opensource.org/licenses/MIT.

*/


#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include <mailxx/detail/ascii.hpp>

namespace mailxx::imap
{

enum class folder_role
{
    none,
    inbox,
    sent,
    drafts,
    trash,
    junk,
    archive,
    flagged,
    all,
    important
};

struct folder_status
{
    std::optional<std::uint32_t> messages;
    std::optional<std::uint32_t> recent;
    std::optional<std::uint32_t> unseen;
    std::optional<std::uint32_t> uid_next;
    std::optional<std::uint32_t> uid_validity;
    std::optional<std::uint64_t> highest_modseq;
};

namespace folder_status_detail
{

[[nodiscard]] inline std::string_view trim_line(std::string_view text) noexcept
{
    while (!text.empty())
    {
        const char ch = text.front();
        if (ch != ' ' && ch != '\t' && ch != '\r' && ch != '\n')
            break;
        text.remove_prefix(1);
    }
    while (!text.empty())
    {
        const char ch = text.back();
        if (ch != ' ' && ch != '\t' && ch != '\r' && ch != '\n')
            break;
        text.remove_suffix(1);
    }
    return text;
}

[[nodiscard]] inline folder_role match_role(std::string_view name) noexcept
{
    if (mailxx::detail::iequals_ascii(name, "Inbox"))
        return folder_role::inbox;
    if (mailxx::detail::iequals_ascii(name, "Sent"))
        return folder_role::sent;
    if (mailxx::detail::iequals_ascii(name, "Drafts"))
        return folder_role::drafts;
    if (mailxx::detail::iequals_ascii(name, "Trash"))
        return folder_role::trash;
    if (mailxx::detail::iequals_ascii(name, "Junk"))
        return folder_role::junk;
    if (mailxx::detail::iequals_ascii(name, "Archive"))
        return folder_role::archive;
    if (mailxx::detail::iequals_ascii(name, "Flagged"))
        return folder_role::flagged;
    if (mailxx::detail::iequals_ascii(name, "All"))
        return folder_role::all;
    if (mailxx::detail::iequals_ascii(name, "Important"))
        return folder_role::important;
    return folder_role::none;
}

struct scanner
{
    std::string_view text;
    std::size_t index = 0;
    bool ok = true;

    [[nodiscard]] bool eof() const noexcept
    {
        return index >= text.size();
    }

    [[nodiscard]] char peek() const noexcept
    {
        return eof() ? '\0' : text[index];
    }

    void skip_spaces() noexcept
    {
        while (!eof() && text[index] == ' ')
            ++index;
    }

    [[nodiscard]] bool consume_word(std::string_view word) noexcept
    {
        skip_spaces();
        if (index + word.size() > text.size() ||
            !mailxx::detail::iequals_ascii(text.substr(index, word.size()), word))
        {
            ok = false;
            return false;
        }
        const std::size_t after = index + word.size();
        if (after < text.size())
        {
            const char next = text[after];
            if (next != ' ' && next != '(' && next != ')')
            {
                ok = false;
                return false;
            }
        }
        index = after;
        return true;
    }

    [[nodiscard]] bool consume_quoted() noexcept
    {
        skip_spaces();
        if (eof() || text[index] != '"')
        {
            ok = false;
            return false;
        }
        ++index;
        while (!eof())
        {
            const char ch = text[index++];
            if (ch == '\\')
            {
                if (eof())
                {
                    ok = false;
                    return false;
                }
                ++index;
            }
            else if (ch == '"')
            {
                return true;
            }
        }
        ok = false;
        return false;
    }

    [[nodiscard]] std::optional<std::string_view> consume_atom() noexcept
    {
        skip_spaces();
        const std::size_t begin = index;
        while (!eof())
        {
            const unsigned char ch = static_cast<unsigned char>(text[index]);
            if (ch == ' ' || ch == '(' || ch == ')' || ch == '"' || ch == '\\' || ch < 0x20 || ch == 0x7f)
                break;
            ++index;
        }
        if (begin == index)
        {
            ok = false;
            return std::nullopt;
        }
        return text.substr(begin, index - begin);
    }

    [[nodiscard]] bool consume_mailbox() noexcept
    {
        skip_spaces();
        if (peek() == '"')
            return consume_quoted();
        if (peek() == '{')
        {
            ok = false;
            return false;
        }
        return consume_atom().has_value();
    }

    [[nodiscard]] std::optional<std::uint64_t> consume_u64() noexcept
    {
        skip_spaces();
        if (eof() || text[index] < '0' || text[index] > '9')
        {
            ok = false;
            return std::nullopt;
        }
        std::uint64_t value = 0;
        while (!eof() && text[index] >= '0' && text[index] <= '9')
        {
            const std::uint64_t digit = static_cast<std::uint64_t>(text[index] - '0');
            if (value > (UINT64_MAX - digit) / 10u)
            {
                ok = false;
                return std::nullopt;
            }
            value = value * 10u + digit;
            ++index;
        }
        if (!eof())
        {
            const char next = text[index];
            if (next != ' ' && next != ')')
            {
                ok = false;
                return std::nullopt;
            }
        }
        return value;
    }

    [[nodiscard]] std::optional<std::uint32_t> consume_u32() noexcept
    {
        const auto value = consume_u64();
        if (!value)
            return std::nullopt;
        if (*value > 0xffffffffull)
        {
            ok = false;
            return std::nullopt;
        }
        return static_cast<std::uint32_t>(*value);
    }

    [[nodiscard]] bool take(char ch) noexcept
    {
        skip_spaces();
        if (eof() || text[index] != ch)
        {
            ok = false;
            return false;
        }
        ++index;
        return true;
    }
};

[[nodiscard]] inline bool assign_status_item(scanner& scan, folder_status& parsed) noexcept
{
    const auto name = scan.consume_atom();
    if (!name)
        return false;

    if (mailxx::detail::iequals_ascii(*name, "MESSAGES"))
    {
        const auto value = scan.consume_u32();
        if (!value)
            return false;
        parsed.messages = *value;
    }
    else if (mailxx::detail::iequals_ascii(*name, "RECENT"))
    {
        const auto value = scan.consume_u32();
        if (!value)
            return false;
        parsed.recent = *value;
    }
    else if (mailxx::detail::iequals_ascii(*name, "UNSEEN"))
    {
        const auto value = scan.consume_u32();
        if (!value)
            return false;
        parsed.unseen = *value;
    }
    else if (mailxx::detail::iequals_ascii(*name, "UIDNEXT"))
    {
        const auto value = scan.consume_u32();
        if (!value)
            return false;
        parsed.uid_next = *value;
    }
    else if (mailxx::detail::iequals_ascii(*name, "UIDVALIDITY"))
    {
        const auto value = scan.consume_u32();
        if (!value)
            return false;
        parsed.uid_validity = *value;
    }
    else if (mailxx::detail::iequals_ascii(*name, "HIGHESTMODSEQ"))
    {
        const auto value = scan.consume_u64();
        if (!value)
            return false;
        parsed.highest_modseq = *value;
    }
    else
    {
        const auto value = scan.consume_u64();
        if (!value)
            return false;
    }
    return scan.ok;
}

} // namespace folder_status_detail

[[nodiscard]] inline folder_role role_from_attributes(std::span<const std::string> attributes)
{
    for (const std::string& attribute : attributes)
    {
        std::string_view token = attribute;
        if (!token.empty() && token.front() == '\\')
            token.remove_prefix(1);
        const folder_role role = folder_status_detail::match_role(token);
        if (role != folder_role::none)
            return role;
    }
    return folder_role::none;
}

[[nodiscard]] inline std::optional<folder_status> parse_status(std::string_view line)
{
    using folder_status_detail::scanner;

    scanner scan{folder_status_detail::trim_line(line)};
    if (!scan.consume_word("*") || !scan.consume_word("STATUS") || !scan.consume_mailbox() || !scan.take('('))
        return std::nullopt;

    folder_status parsed;
    while (scan.ok && !scan.eof())
    {
        scan.skip_spaces();
        if (scan.peek() == ')')
            break;
        if (!folder_status_detail::assign_status_item(scan, parsed))
            return std::nullopt;
    }
    if (!scan.take(')'))
        return std::nullopt;
    scan.skip_spaces();
    if (!scan.ok || !scan.eof())
        return std::nullopt;
    return parsed;
}

} // namespace mailxx::imap
