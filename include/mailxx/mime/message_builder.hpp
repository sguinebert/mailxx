#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <mailxx/detail/sanitize.hpp>
#include <mailxx/mime/message.hpp>

namespace mailxx
{

/// Compose common UTF-8 messages. File contents are read only at submission
/// or during explicit offline serialization.
class message_builder
{
public:
    message_builder& from(const std::string& address) { return from({}, address); }

    message_builder& from(const std::string& name, const std::string& address)
    {
        sender_ = mail_address(header(name), address);
        return *this;
    }

    message_builder& to(const std::string& address) { return to({}, address); }
    message_builder& cc(const std::string& address) { return cc({}, address); }
    message_builder& bcc(const std::string& address) { return bcc({}, address); }

    message_builder& to(const std::string& name, const std::string& address)
    {
        to_.emplace_back(header(name), address);
        return *this;
    }

    message_builder& cc(const std::string& name, const std::string& address)
    {
        cc_.emplace_back(header(name), address);
        return *this;
    }

    message_builder& bcc(const std::string& name, const std::string& address)
    {
        bcc_.emplace_back(header(name), address);
        return *this;
    }

    message_builder& subject(std::string value) { subject_ = std::move(value); return *this; }
    message_builder& text(std::string value) { text_ = std::move(value); return *this; }
    message_builder& html(std::string value) { html_ = std::move(value); return *this; }

    message_builder& attach(std::filesystem::path path)
    {
        const auto ext = path.extension();
        if (ext == ".pdf" || ext == ".PDF")
            return attach(std::move(path), {mime::media_type_t::APPLICATION, "pdf"});
        return attach(std::move(path), {mime::media_type_t::APPLICATION, "octet-stream"});
    }

    message_builder& attach(std::filesystem::path path, mime::content_type_t type)
    {
        files_.emplace_back(std::move(path), std::move(type));
        return *this;
    }

    [[nodiscard]] result<message> build() const
    {
        MAILXX_TRY(validate(sender_));
        if (to_.empty() && cc_.empty() && bcc_.empty())
            return fail<message>(errc::codec_invalid_input, "At least one recipient is required.");
        MAILXX_TRY(detail::ensure_no_crlf_or_nul(subject_, "subject"));
        message msg;
        msg.from(sender_);
        msg.subject_raw(header(subject_));
        for (const auto& address : to_)
        {
            MAILXX_TRY(validate(address));
            msg.add_recipient(address);
        }
        for (const auto& address : cc_)
        {
            MAILXX_TRY(validate(address));
            msg.add_cc_recipient(address);
        }
        for (const auto& address : bcc_)
        {
            MAILXX_TRY(validate(address));
            msg.add_bcc_recipient(address);
        }

        if (files_.empty())
            MAILXX_TRY(set_body(msg));
        else
        {
            mime body;
            MAILXX_TRY(set_body(body));
            msg.add_part(body);
            for (const auto& [path, type] : files_)
            {
                if (!path.has_filename() || path.filename() == "." || path.filename() == ".." ||
                    path.native().find(std::filesystem::path::value_type{}) != std::filesystem::path::string_type::npos)
                    return fail<message>(errc::codec_invalid_input, "Invalid attachment path.");
                const auto name = path.filename().u8string();
                const std::string utf8(name.begin(), name.end());
                MAILXX_TRY(detail::ensure_no_crlf_or_nul(utf8, "attachment filename"));
                MAILXX_TRY(msg.attach_file(path, header(utf8, codec::codec_t::PERCENT), type));
            }
        }
        return ok(std::move(msg));
    }

private:
    static string_t header(const std::string& value, codec::codec_t encoding = codec::codec_t::BASE64)
    {
        return codec::is_utf8_string(value) ? string_t(value, codec::CHARSET_UTF8, encoding) : string_t(value);
    }

    static result_void validate(const mail_address& mailbox)
    {
        MAILXX_TRY(detail::ensure_no_crlf_or_nul(mailbox.name.buffer, "display name"));
        const auto& address = mailbox.address;
        MAILXX_TRY(detail::ensure_no_crlf_or_nul(address, "email address"));
        const auto at = address.find('@');
        if (at == 0 || at == address.npos || at + 1 == address.size() ||
            at != address.rfind('@') || address.find_first_of(" \t<>,;") != address.npos)
            return fail_void(errc::codec_invalid_input, "Expected one bare email address.");
        return ok();
    }

    static result_void set_text(mime& part, const char* subtype, const std::string& value)
    {
        MAILXX_TRY(part.content_type(mime::media_type_t::TEXT, subtype, codec::CHARSET_UTF8));
        part.content_transfer_encoding(mime::content_transfer_encoding_t::QUOTED_PRINTABLE);
        part.content(value);
        return ok();
    }

    result_void set_body(mime& body) const
    {
        if (!html_)
            return set_text(body, "plain", text_ ? *text_ : std::string{});
        if (!text_)
            return set_text(body, "html", *html_);
        MAILXX_TRY(body.content_type(mime::media_type_t::MULTIPART, "alternative"));
        body.boundary(body.content_type().make_boundary());
        mime plain, rich;
        MAILXX_TRY(set_text(plain, "plain", *text_));
        MAILXX_TRY(set_text(rich, "html", *html_));
        body.add_part(plain);
        body.add_part(rich);
        return ok();
    }

    mail_address sender_;
    std::vector<mail_address> to_, cc_, bcc_;
    std::string subject_;
    std::optional<std::string> text_, html_;
    std::vector<std::pair<std::filesystem::path, mime::content_type_t>> files_;
};

} // namespace mailxx
