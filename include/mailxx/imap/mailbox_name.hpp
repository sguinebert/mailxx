/*

mailbox_name.hpp
----------------

Copyright (C) 2025, Sylvain Guinebert (github.com/sguinebert).

Distributed under the MIT license, see the accompanying file LICENSE or
copy at https://opensource.org/licenses/MIT.

*/


#pragma once

#include <string>
#include <string_view>

#include <mailxx/detail/result.hpp>
#include <mailxx/detail/sanitize.hpp>
#include <mailxx/imap/types.hpp>
#include <mailxx/imap/utf7.hpp>

namespace mailxx::imap
{

enum class mailbox_encoding
{
    modified_utf7,
    utf8
};

[[nodiscard]] inline result<std::string> encode_mailbox_name(std::string_view utf8_name,
    mailbox_encoding encoding)
{
    MAILXX_TRY(mailxx::detail::ensure_no_crlf_or_nul(utf8_name, "astring"));

    switch (encoding)
    {
    case mailbox_encoding::modified_utf7:
        return to_mailbox(utf8_name);
    case mailbox_encoding::utf8:
        return to_astring(utf8_name);
    }

    return mailxx::fail<std::string>(mailxx::errc::codec_invalid_input, "invalid mailbox encoding");
}

[[nodiscard]] inline result<std::string> decode_mailbox_name(std::string_view unquoted_wire_name,
    mailbox_encoding encoding)
{
    MAILXX_TRY(mailxx::detail::ensure_no_crlf_or_nul(unquoted_wire_name, "astring"));

    switch (encoding)
    {
    case mailbox_encoding::modified_utf7:
        return mailxx::decode_modified_utf7(unquoted_wire_name);
    case mailbox_encoding::utf8:
        return mailxx::ok(std::string(unquoted_wire_name));
    }

    return mailxx::fail<std::string>(mailxx::errc::codec_invalid_input, "invalid mailbox encoding");
}

} // namespace mailxx::imap
