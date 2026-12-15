/*

sync_parse.hpp
--------------

Parse the RFC 7162 VANISHED untagged response.

Copyright (C) 2025, Sylvain Guinebert (github.com/sguinebert).

Distributed under the MIT license, see the accompanying file LICENSE or
copy at https://opensource.org/licenses/MIT.

*/


#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

namespace mailxx::imap
{

struct uid_range
{
    std::uint32_t first = 0;
    std::uint32_t last = 0;
};

struct vanished
{
    bool earlier = false;
    std::vector<uid_range> ranges;
};

[[nodiscard]] inline std::optional<vanished> parse_vanished(std::string_view line)
{
    const auto is_edge = [](char ch) noexcept
    {
        return ch == ' ' || ch == '\r' || ch == '\n';
    };
    const auto trim = [&](std::string_view text) noexcept
    {
        while (!text.empty() && is_edge(text.front()))
            text.remove_prefix(1);
        while (!text.empty() && is_edge(text.back()))
            text.remove_suffix(1);
        return text;
    };
    const auto ltrim = [](std::string_view text) noexcept
    {
        while (!text.empty() && text.front() == ' ')
            text.remove_prefix(1);
        return text;
    };
    const auto iequals = [](std::string_view left, std::string_view right) noexcept
    {
        if (left.size() != right.size())
            return false;
        for (std::size_t i = 0; i < left.size(); ++i)
        {
            unsigned char a = static_cast<unsigned char>(left[i]);
            unsigned char b = static_cast<unsigned char>(right[i]);
            if (a >= 'a' && a <= 'z')
                a = static_cast<unsigned char>(a - 'a' + 'A');
            if (b >= 'a' && b <= 'z')
                b = static_cast<unsigned char>(b - 'a' + 'A');
            if (a != b)
                return false;
        }
        return true;
    };
    const auto parse_u32 = [](std::string_view text, std::size_t& index, std::uint32_t& out) noexcept
    {
        if (index >= text.size() || text[index] < '0' || text[index] > '9')
            return false;
        std::uint64_t value = 0;
        while (index < text.size() && text[index] >= '0' && text[index] <= '9')
        {
            value = value * 10u + static_cast<std::uint64_t>(text[index] - '0');
            if (value > 0xffffffffull)
                return false;
            ++index;
        }
        out = static_cast<std::uint32_t>(value);
        return true;
    };
    const auto parse_set = [&](std::string_view set, std::vector<uid_range>& ranges)
    {
        if (set.empty())
            return false;
        std::size_t index = 0;
        while (index < set.size())
        {
            if (!ranges.empty())
            {
                if (set[index] != ',')
                    return false;
                ++index;
            }
            std::uint32_t first = 0;
            if (!parse_u32(set, index, first))
                return false;
            std::uint32_t last = first;
            if (index < set.size() && set[index] == ':')
            {
                ++index;
                if (!parse_u32(set, index, last) || first > last)
                    return false;
            }
            ranges.push_back(uid_range{first, last});
        }
        return true;
    };

    line = trim(line);
    if (line.empty() || line.front() != '*')
        return std::nullopt;
    line.remove_prefix(1);
    if (line.empty() || line.front() != ' ')
        return std::nullopt;
    line = ltrim(line);

    const auto keyword_end = line.find(' ');
    const std::string_view keyword = keyword_end == std::string_view::npos ? line : line.substr(0, keyword_end);
    if (!iequals(keyword, "VANISHED"))
        return std::nullopt;
    line = keyword_end == std::string_view::npos ? std::string_view{} : ltrim(line.substr(keyword_end + 1));

    vanished parsed;
    if (!line.empty() && line.front() == '(')
    {
        const auto tag_end = line.find(' ');
        const std::string_view tag = tag_end == std::string_view::npos ? line : line.substr(0, tag_end);
        if (!iequals(tag, "(EARLIER)"))
            return std::nullopt;
        parsed.earlier = true;
        line = tag_end == std::string_view::npos ? std::string_view{} : ltrim(line.substr(tag_end + 1));
        if (line.empty())
            return std::nullopt;
    }
    else if (line.empty())
    {
        return parsed;
    }

    if (line.find(' ') != std::string_view::npos)
        return std::nullopt;
    if (!parse_set(line, parsed.ranges))
        return std::nullopt;
    return parsed;
}

} // namespace mailxx::imap
