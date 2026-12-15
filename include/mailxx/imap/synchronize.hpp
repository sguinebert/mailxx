#pragma once

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <mailxx/imap/fetch_tree.hpp>
#include <mailxx/imap/sync_parse.hpp>
#include <mailxx/imap/types.hpp>

namespace mailxx::imap
{

/// Persist one checkpoint per account and mailbox after applying the changes.
struct mailbox_checkpoint
{
    std::string mailbox;
    std::uint32_t uid_validity = 0;
    std::optional<std::uint64_t> highest_modseq;
    /// Each flag list is sorted, deduplicated and folded to ASCII uppercase.
    std::map<std::uint32_t, std::vector<std::string>> flags_by_uid;
};

struct mailbox_changes
{
    mailbox_checkpoint checkpoint;
    std::vector<std::uint32_t> added;
    std::vector<std::uint32_t> removed;
    std::vector<std::uint32_t> flags_changed;
    bool reset = false; ///< Discard the previous UID namespace before applying added.
    bool incremental = false;
};

namespace detail
{

inline bool same_mailbox(std::string_view a, std::string_view b)
{
    return a == b || (iequals_ascii(a, "INBOX") && iequals_ascii(b, "INBOX"));
}

// Parse exactly the attributes requested by a flag sync. FLAGS () is a
// complete update. A missing FLAGS or UID must never erase cached flags.
inline bool apply_flag_update(std::string_view line, mailbox_checkpoint& checkpoint)
{
    fetch_detail::fetch_scan scan{line};
    const auto atom = [&] {
        scan.skip();
        const auto start = scan.i;
        while (scan.i < line.size() && !scan.is_delim(line[scan.i]))
            ++scan.i;
        return line.substr(start, scan.i - start);
    };
    if (atom() != "*" || !scan.u32().value_or(0) || !iequals_ascii(atom(), "FETCH") || !scan.take('('))
        return false;
    std::uint32_t uid = 0;
    bool has_flags = false;
    std::vector<std::string> flags;
    while (!scan.peek(')'))
    {
        const auto key = atom();
        if (iequals_ascii(key, "UID") && !uid)
        {
            uid = scan.u32().value_or(0);
            if (!uid)
                return false;
        }
        else if (iequals_ascii(key, "FLAGS") && !has_flags)
        {
            if (!scan.take('('))
                return false;
            while (!scan.peek(')'))
            {
                const auto flag = atom();
                if (flag.empty())
                    return false;
                auto& value = flags.emplace_back(flag);
                std::transform(value.begin(), value.end(), value.begin(), fetch_detail::fetch_scan::upper_ascii);
            }
            scan.take(')');
            has_flags = true;
        }
        else if (iequals_ascii(key, "MODSEQ"))
        {
            if (!scan.take('(') || !scan.skip_number() || !scan.take(')'))
                return false;
        }
        else
            return false;
    }
    scan.take(')');
    scan.skip();
    if (!scan.ok || scan.i != line.size() || !has_flags || !uid)
        return false;
    std::sort(flags.begin(), flags.end());
    flags.erase(std::unique(flags.begin(), flags.end()), flags.end());
    checkpoint.flags_by_uid.insert_or_assign(uid, std::move(flags));
    return true;
}

inline bool apply_updates(mailbox_checkpoint& checkpoint, const response& resp,
    std::uint32_t expected, bool incremental, std::size_t limit)
{
    auto& messages = checkpoint.flags_by_uid;
    if (resp.st != status::ok)
        return false;
    for (const auto& line : resp.untagged_lines)
    {
        if (untagged_tail(line, "VANISHED"))
        {
            auto removed = parse_vanished(line);
            if (!incremental || !removed || removed->ranges.empty())
                return false;
            for (const auto& range : removed->ranges)
            {
                if (range.first == 0)
                    return false;
                // Erase only known UIDs. Never expand a range into individual IDs.
                messages.erase(messages.lower_bound(range.first), messages.upper_bound(range.last));
            }
            continue;
        }
        const auto event = parse_idle_event(line);
        if (event.kind == idle_event_kind::expunge ||
            (event.kind == idle_event_kind::exists && event.number != expected))
            return false;
        if (event.kind == idle_event_kind::fetch &&
            (!apply_flag_update(line, checkpoint) || messages.size() > limit))
            return false;
    }
    return messages.size() == expected;
}

inline mailbox_changes compare_checkpoints(const mailbox_checkpoint& previous,
    mailbox_checkpoint current, bool incremental)
{
    mailbox_changes changes;
    changes.incremental = incremental;
    changes.reset = previous.uid_validity && (!same_mailbox(previous.mailbox, current.mailbox) ||
        previous.uid_validity != current.uid_validity);
    const bool comparable = previous.uid_validity && !changes.reset;
    for (const auto& [uid, flags] : current.flags_by_uid)
    {
        auto old = previous.flags_by_uid.find(uid);
        if (!comparable || old == previous.flags_by_uid.end())
            changes.added.push_back(uid);
        else if (old->second != flags)
            changes.flags_changed.push_back(uid);
    }
    if (comparable)
        for (const auto& [uid, flags] : previous.flags_by_uid)
            if (!current.flags_by_uid.contains(uid))
                changes.removed.push_back(uid);
    changes.checkpoint = std::move(current);
    return changes;
}

} // namespace detail
} // namespace mailxx::imap
