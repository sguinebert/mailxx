#pragma once

/*

mime.cpp
--------

Copyright (C) 2016, Tomislav Karastojkovic (http://www.alepho.com).

Distributed under the MIT license, see the accompanying file LICENSE or
copy at https://opensource.org/licenses/MIT.

*/


#include <string>
#include <string_view>
#include <fstream>
#include <sstream>
#include <map>
#include <vector>
#include <random>
#include <charconv>
#include <system_error>
#include <mailxx/detail/regex.hpp>
#include <boost/algorithm/string/trim.hpp>
#include <boost/algorithm/string/predicate.hpp>
#include <mailxx/codec/base64.hpp>
#include <mailxx/codec/quoted_printable.hpp>
#include <mailxx/codec/bit7.hpp>
#include <mailxx/codec/bit8.hpp>
#include <mailxx/codec/binary.hpp>
#include <mailxx/codec/q_codec.hpp>
#include <mailxx/codec/percent.hpp>
#include <algorithm>
#include <cctype>
#include <utility>


namespace mailxx
{

namespace detail
{
inline std::string codec_error_message(const error_info& err)
{
    std::string msg = err.message.empty() ? std::string(to_string(err.code)) : err.message;
    if (!err.detail.empty())
    {
        if (!msg.empty())
            msg += ": ";
        msg += err.detail;
    }
    return msg;
}

} // namespace detail

inline const std::string mime::CONTENT_ID_HEADER{"Content-ID"};
inline const std::string mime::ADDRESS_BEGIN_STR(1, ADDRESS_BEGIN_CHAR);
inline const std::string mime::ADDRESS_END_STR(1, ADDRESS_END_CHAR);
inline const std::string mime::MESSAGE_ID_REGEX = "([a-zA-Z0-9\\!#\\$%&'\\*\\+\\-\\./=\\?\\^\\_`\\{\\|\\}\\~]+)"
    "\\@([a-zA-Z0-9\\!#\\$%&'\\*\\+\\-\\./=\\?\\^\\_`\\{\\|\\}\\~]+)";
inline const std::string mime::MESSAGE_ID_REGEX_NS = "([a-zA-Z0-9\\!#\\$%&'\\*\\+\\-\\./=\\?\\^\\_`\\{\\|\\}\\~\\@\\\\ \\t<\\>]*)";
inline const std::string mime::content_type_t::ATTR_CHARSET{"charset"};
inline const std::string mime::content_type_t::ATTR_BOUNDARY{"boundary"};


inline mime::content_type_t::content_type_t() : media_type_(media_type_t::NONE)
{
}


inline mime::content_type_t::content_type_t(media_type_t media_type, const std::string& media_subtype, const std::string& charset)
{
    media_type_ = media_type;
    media_subtype_ = boost::algorithm::to_lower_copy(media_subtype);
    if (!charset.empty())
        attributes_[ATTR_CHARSET] = charset;
}


inline mime::content_type_t::content_type_t(media_type_t media_type, const std::string& media_subtype, const attributes_t& attributes, const std::string& charset)
{
    media_type_ = media_type;
    media_subtype_ = boost::algorithm::to_lower_copy(media_subtype);
    attributes_ = attributes;
    if (!charset.empty())
        attributes_[ATTR_CHARSET] = charset;
}


inline mime::content_type_t& mime::content_type_t::operator=(const mime::content_type_t& cont_type)
{
    if (this != &cont_type)
    {
        media_type_ = cont_type.media_type_;
        media_subtype_ = boost::algorithm::to_lower_copy(cont_type.media_subtype_);
        attributes_ = cont_type.attributes_;
    }
    return *this;
}


inline mime::content_type_t& mime::content_type()
{
    return content_type_;
}


inline mime::media_type_t mime::content_type_t::media_type() const
{
    return media_type_;
}

inline std::string mime::content_type_t::media_subtype() const
{
    return media_subtype_;
}


inline string_t mime::content_type_t::charset() const
{
    if (attributes_.find(ATTR_CHARSET) != attributes_.end())
        return attributes_.at(ATTR_CHARSET);
    return "";
}


inline void mime::boundary(const std::string& bound)
{
    content_type_.boundary(bound);
}

inline std::string mime::boundary() const
{
    return content_type_.boundary();
}

inline std::string mime::content_type_t::boundary() const
{
    if (attributes_.find(ATTR_BOUNDARY) != attributes_.end())
        return attributes_.at(ATTR_BOUNDARY);
    return "";
}


inline void mime::content_type_t::boundary(const std::string& bound)
{
    attributes_[ATTR_BOUNDARY] = bound;
}


inline mime::attributes_t mime::content_type_t::attributes() const
{
    return attributes_;
}


inline void mime::content_type_t::add_attribute(std::string name, string_t value)
{
    attributes_[name] = value;
}


inline std::string mime::content_type_t::make_boundary() const
{
    std::string bound;
    static std::string::size_type BOUND_LEN = 10;
    bound.reserve(BOUND_LEN);
    std::random_device rng;
    std::uniform_int_distribution<> index_dist(0, codec::HEX_DIGITS.size() - 1);
    for (std::string::size_type i = 0; i < BOUND_LEN; i++)
        bound += codec::HEX_DIGITS[index_dist(rng)];
    return BOUNDARY_DELIMITER + BOUNDARY_DELIMITER + BOUNDARY_DELIMITER + BOUNDARY_DELIMITER + bound;
}


inline const std::string mime::CONTENT_TYPE_HEADER{"Content-Type"};
inline const std::string mime::CONTENT_TRANSFER_ENCODING_HEADER{"Content-Transfer-Encoding"};
inline const std::string mime::CONTENT_TRANSFER_ENCODING_BASE64{"Base64"};
inline const std::string mime::CONTENT_TRANSFER_ENCODING_BIT7{"7bit"};
inline const std::string mime::CONTENT_TRANSFER_ENCODING_BIT8{"8bit"};
inline const std::string mime::CONTENT_TRANSFER_ENCODING_QUOTED_PRINTABLE{"Quoted-Printable"};
inline const std::string mime::CONTENT_TRANSFER_ENCODING_BINARY{"Binary"};
inline const std::string mime::CONTENT_DISPOSITION_HEADER{"Content-Disposition"};
inline const std::string mime::CONTENT_DISPOSITION_ATTACHMENT{"attachment"};
inline const std::string mime::CONTENT_DISPOSITION_INLINE{"inline"};
inline const std::string mime::NEW_LINE_INDENT{"  "};
inline const std::string mime::HEADER_SEPARATOR_STR{": "};
inline const std::string mime::NAME_VALUE_SEPARATOR_STR{"="};
inline const std::string mime::ATTRIBUTES_SEPARATOR_STR{"; "};
inline const std::string mime::ATTRIBUTE_CONTINUATION_INDICATOR{"*"};
inline const std::string mime::ATTRIBUTE_NAME{"name"};
inline const std::string mime::ATTRIBUTE_FILENAME{"filename"};
inline const std::string mime::BOUNDARY_DELIMITER(2, '-');
inline const std::string mime::QTEXT{"\t !#$%&'()*+,-.@/:;<=>?[]^_`{|}~"};
// exluded double quote and backslash characters from the header name
inline const detail::regex mime::HEADER_NAME_REGEX{R"(([a-zA-Z0-9\!#\$%&'\(\)\*\+\-\./;\<=\>\?@\[\\\]\^\_`\{\|\}\~]+))"};
inline const detail::regex mime::HEADER_VALUE_REGEX{R"(([a-zA-Z0-9\ \t\!\"#\$%&'\(\)\*\+\,\-\./:;\<=\>\?@\[\\\]\^\_`\{\|\}\~]+))"};
inline const std::string mime::CONTENT_ATTR_ALPHABET{"!#$%&'*+-.^_`|~"};
inline const std::string mime::CONTENT_HEADER_VALUE_ALPHABET{"!#$%&*+-./^_`|~"};


inline mime::mime() : version_("1.0"), line_policy_(codec::line_len_policy_t::MANDATORY),
    strict_mode_(false), strict_codec_mode_(false), content_type_(media_type_t::NONE, ""),
    encoding_(content_transfer_encoding_t::NONE), disposition_(content_disposition_t::NONE), parsing_header_(true),
    mime_status_(mime_parsing_status_t::NONE)
{
}


inline result_void mime::format(std::string& mime_str, bool dot_escape) const
{
    if (!content_type_.boundary().empty() && content_type_.media_type() != media_type_t::MULTIPART)
        return fail_void(errc::mime_parse_error, "Formatting failure, non multipart message with boundary.", "");

    std::string header;
    MAILXX_TRY_ASSIGN(header, format_header());
    mime_str += header + codec::END_OF_LINE;
    std::string content;
    MAILXX_TRY_ASSIGN(content, format_content(dot_escape));
    mime_str += content;

    if (!parts_.empty())
    {
        if (!content.empty())
            mime_str += codec::END_OF_LINE;

        // Recursively format mime parts.

        for (auto& p : parts_)
        {
            std::string p_str;
            MAILXX_TRY(p.format(p_str, dot_escape));
            mime_str += BOUNDARY_DELIMITER + content_type_.boundary() + codec::END_OF_LINE + p_str + codec::END_OF_LINE;
        }
        mime_str += BOUNDARY_DELIMITER + content_type_.boundary() + BOUNDARY_DELIMITER + codec::END_OF_LINE;
    }

    return ok();
}


#if defined(__cpp_char8_t)
inline result_void mime::format(std::u8string& mime_str, bool dot_escape) const
{
    std::string ms(reinterpret_cast<const char*>(mime_str.data()), mime_str.size());
    MAILXX_TRY(format(ms, dot_escape));
    mime_str.assign(reinterpret_cast<const char8_t*>(ms.data()), ms.size());
    return ok();
}
#endif


inline result_void mime::parse(const std::string& mime_string, bool dot_escape)
{
    return parse(std::string_view(mime_string), dot_escape);
}


inline result_void mime::parse(std::string_view mime_string, bool dot_escape)
{
    std::string_view::size_type line_begin = 0;
    std::string_view::size_type line_end = mime_string.find(codec::END_OF_LINE, line_begin);
    while (line_end != std::string_view::npos)
    {
        const auto line = mime_string.substr(line_begin, line_end - line_begin);
        MAILXX_TRY(parse_by_line(line, dot_escape));
        line_end += codec::END_OF_LINE.length();
        line_begin = line_end;
        line_end = mime_string.find(codec::END_OF_LINE, line_begin);
    }
    const auto tail = mime_string.substr(line_begin);
    if (!tail.empty())
        MAILXX_TRY(parse_by_line(tail, dot_escape));
    MAILXX_TRY(parse_by_line(std::string_view(codec::END_OF_LINE), dot_escape));
    return ok();
}


#if defined(__cpp_char8_t)
inline result_void mime::parse(const std::u8string& mime_string, bool dot_escape)
{
    return parse(std::string(reinterpret_cast<const char*>(mime_string.data()), mime_string.size()), dot_escape);
}
#endif


inline result_void mime::parse_by_line(std::string_view line, bool dot_escape)
{
    if (line.length() > std::string::size_type(line_policy_))
        return fail_void(errc::mime_parse_error, "Line policy overflow in a header.", "Line is `" + std::string(line) + "`.");

    // mark end of header and parse it
    if (parsing_header_ && line.empty())
    {
        parsing_header_ = false;
        MAILXX_TRY(parse_header());
    }
    else
    {
        if (parsing_header_)
            parsed_headers_.emplace_back(line);
        else
        {
            // end of message reached, decode the body
                if (line == codec::END_OF_LINE)
                {
                    MAILXX_TRY(parse_content());
                    mime_status_ = mime_parsing_status_t::END;
                }
            // parsing the body
            else
            {
                // mime part sequence begins
                if (line == BOUNDARY_DELIMITER + content_type_.boundary() && !content_type_.boundary().empty())
                {
                    mime_status_ = mime_parsing_status_t::BEGIN;
                    // begin of another mime part means that the current part (if exists) is ended and parsed; another part is created
                    if (!parts_.empty())
                        MAILXX_TRY(parts_.back().parse_by_line(codec::END_OF_LINE));
                    mime m;
                    m.line_policy(line_policy_);
                    m.strict_mode(strict_mode_);
                    m.strict_codec_mode(strict_codec_mode_);
                    parts_.push_back(m);
                }
                // mime part sequence ends, so parse the last mime part
                else if (line == BOUNDARY_DELIMITER + content_type_.boundary() + BOUNDARY_DELIMITER && !content_type_.boundary().empty())
                {
                    mime_status_ = mime_parsing_status_t::END;
                    MAILXX_TRY(parts_.back().parse_by_line(codec::END_OF_LINE));
                }
                // mime content being parsed
                else
                {
                    // parser entered mime body
                    if (mime_status_ == mime_parsing_status_t::BEGIN)
                        MAILXX_TRY(parts_.back().parse_by_line(line, dot_escape));
                    // put the line into `parsed_body_` until the whole body is read for parsing
                    else
                    {
                        if (dot_escape && !line.empty() && line[0] == codec::DOT_CHAR)
                            parsed_body_.emplace_back(line.substr(1));
                        else
                            parsed_body_.emplace_back(line);
                    }
                }
            }
        }
    }

    return ok();
}


inline result_void mime::content_type(const content_type_t& cont_type)
{
    if (cont_type.media_type() != media_type_t::NONE && cont_type.media_subtype().empty())
        return fail_void(errc::mime_parse_error, "Bad content type.", "Media type is none, subtype is `" + cont_type.media_subtype() + "`.");
    content_type_literal_.clear();
    content_type_ = cont_type;
    return ok();
}


inline result_void mime::content_type(media_type_t media_type, const std::string& media_subtype, const std::string& charset)
{
    content_type_t c(media_type, media_subtype, boost::algorithm::to_lower_copy(charset));
    return content_type(c);
}


inline result_void mime::content_type(media_type_t media_type, const std::string& media_subtype, const attributes_t& attributes,
	const std::string& charset)
{
    content_type_t c(media_type, media_subtype, attributes, boost::algorithm::to_lower_copy(charset));
    return content_type(c);
}


inline result_void mime::content_type_literal(std::string value)
{
    if (value.empty() || value.find(CONTENT_SUBTYPE_SEPARATOR) == std::string::npos ||
        value.find(ATTRIBUTES_SEPARATOR_CHAR) != std::string::npos)
    {
        return fail_void(errc::mime_parse_error, "Bad content type literal.", std::move(value));
    }
    if (!detail::is_valid_header_value(value))
        return fail_void(errc::mime_parse_error, "Bad content type literal.", std::move(value));

    content_type_literal_ = std::move(value);
    return ok();
}


inline std::string mime::content_type_literal() const
{
    return content_type_literal_;
}


inline result_void mime::content_id(std::string id)
{
    const detail::regex r(strict_mode_ ? MESSAGE_ID_REGEX : MESSAGE_ID_REGEX_NS);
    detail::smatch m;

    if (!detail::regex_match(id, m, r))
        return fail_void(errc::mime_parse_error, "Invalid content ID.", "Content ID is `" + id + "`.");

    content_id_ = std::move(id);
    return ok();
}


inline std::string mime::content_id() const
{
    return content_id_;
}


inline void mime::name(const string_t& mime_name)
{
    name_ = mime_name;
}


inline string_t mime::name() const
{
    return name_;
}


inline void mime::content_transfer_encoding(content_transfer_encoding_t encoding)
{
    encoding_ = encoding;
}


inline mime::content_transfer_encoding_t mime::content_transfer_encoding() const
{
    return encoding_;
}


inline void mime::content_disposition(content_disposition_t disposition)
{
    disposition_ = disposition;
}


inline mime::content_disposition_t mime::content_disposition() const
{
    return disposition_;
}


inline void mime::content(const std::string& content_str)
{
    content_ = content_str;
    attachment_source_.reset();
}


#if defined(__cpp_char8_t)
inline void mime::content(const std::u8string& content_str)
{
    content_.assign(reinterpret_cast<const char*>(content_str.data()), content_str.size());
    attachment_source_.reset();
}
#endif


inline std::string mime::content() const
{
    return content_;
}


inline void mime::add_part(const mime& part)
{
    parts_.push_back(part);
}


inline std::vector<mime> mime::parts() const
{
    return parts_;
}


inline result_void mime::add_header(const std::string& name, const std::string& value)
{
    if (!detail::is_valid_header_name(name))
        return fail_void(errc::mime_parse_error, "Header name format error.", "Name is `" + name + "`.");
    if (!detail::is_valid_header_value(value))
        return fail_void(errc::mime_parse_error, "Header value Format error.", "Value is `" + value + "`.");

    custom_headers_.insert(std::make_pair(name, value));
    return ok();
}


inline void mime::remove_header(const std::string& name)
{
    custom_headers_.erase(name);
}


inline const mime::headers_t& mime::headers() const
{
    return custom_headers_;
}


inline void mime::line_policy(codec::line_len_policy_t line_policy)
{
    line_policy_ = line_policy;
}


inline codec::line_len_policy_t mime::line_policy() const
{
    return line_policy_;
}


inline void mime::strict_mode(bool mode)
{
    strict_mode_ = mode;
}


inline bool mime::strict_mode() const
{
    return strict_mode_;
}


inline void mime::strict_codec_mode(bool mode)
{
    strict_codec_mode_ = mode;
}


inline bool mime::strict_codec_mode() const
{
    return strict_codec_mode_;
}


inline result<std::string> mime::format_many_ids(const std::vector<std::string>& ids, const std::string& header_name) const
{
    if (ids.empty())
        return fail<std::string>(errc::mime_parse_error, "Header value format error.",
            "Header is `" + header_name + "`.");

    const auto limit = static_cast<std::string::size_type>(line_policy_);
    const auto header_len = header_name.size() + HEADER_SEPARATOR_STR.size();
    if (header_len >= limit || limit <= NEW_LINE_INDENT.size())
        return fail<std::string>(errc::mime_parse_error, "Identifier exceeds the line policy.",
            "Header is `" + header_name + "`.");

    const auto continuation_room = limit - NEW_LINE_INDENT.size();
    std::string folded;
    std::string::size_type column = header_len;

    for (const auto& id : ids)
    {
        const std::string token = ADDRESS_BEGIN_STR + id + ADDRESS_END_STR;
        if (token.size() > continuation_room)
            return fail<std::string>(errc::mime_parse_error, "Identifier exceeds the line policy.",
                "Header is `" + header_name + "`.");

        if (folded.empty())
        {
            if (header_len + token.size() <= limit)
            {
                folded = token;
                column = header_len + token.size();
            }
            else
            {
                folded = codec::END_OF_LINE + NEW_LINE_INDENT + token;
                column = NEW_LINE_INDENT.size() + token.size();
            }
            continue;
        }

        if (column + 1 + token.size() <= limit)
        {
            folded += codec::SPACE_STR + token;
            column += 1 + token.size();
        }
        else
        {
            folded += codec::END_OF_LINE + NEW_LINE_INDENT + token;
            column = NEW_LINE_INDENT.size() + token.size();
        }
    }

    folded += codec::END_OF_LINE;
    return ok(std::move(folded));
}


inline result<std::string> mime::format_many_ids(const std::string& id, const std::string& header_name) const
{
    return format_many_ids(std::vector<std::string>{id}, header_name);
}

inline result<std::vector<std::string>> mime::parse_many_ids(const std::string& ids) const
{
    if (!strict_mode_)
        return ok(std::vector<std::string>{ids});

    std::vector<std::string> idv;
    auto start = ids.cbegin();
    auto end = ids.cend();
    detail::match_flag_type flags = detail::match_default | detail::match_not_null;
    detail::match_results<std::string::const_iterator> tokens;
    bool all_tokens_parsed = false;
    const std::string ANGLED_MESSAGE_ID_REGEX = codec::LESS_THAN_STR + MESSAGE_ID_REGEX + codec::GREATER_THAN_STR;
    const detail::regex rgx(ANGLED_MESSAGE_ID_REGEX);
    while (detail::regex_search(start, end, tokens, rgx, flags))
    {
        std::string id = tokens[0];
        boost::algorithm::trim_left_if(id, boost::algorithm::is_any_of(codec::LESS_THAN_STR));
        boost::algorithm::trim_right_if(id, boost::algorithm::is_any_of(codec::GREATER_THAN_STR));
        idv.push_back(id);
        start = tokens[0].second;
        all_tokens_parsed = (start == end);
    }

    if (!all_tokens_parsed)
        return fail<std::vector<std::string>>(errc::mime_parse_error, "Parsing failure of the ID.", "ID is `" + ids + "`.");

    return ok(std::move(idv));
}


inline result<std::string> mime::format_header() const
{
    std::string ct;
    MAILXX_TRY_ASSIGN(ct, format_content_type());
    std::string te;
    MAILXX_TRY_ASSIGN(te, format_transfer_encoding());
    std::string cd;
    MAILXX_TRY_ASSIGN(cd, format_content_disposition());
    std::string cid;
    MAILXX_TRY_ASSIGN(cid, format_content_id());
    std::string header = ct + te + cd + cid;

    for (const auto& hdr : custom_headers_)
    {
        std::string::size_type l1p = static_cast<std::string::size_type>(line_policy_) - hdr.first.length() - HEADER_SEPARATOR_STR.length();
        bit7 b7(l1p, static_cast<std::string::size_type>(line_policy_));
        auto hdr_enc = b7.encode(hdr.second);
        if (!hdr_enc)
            return fail<std::string>(errc::mime_parse_error, "mime format error", detail::codec_error_message(hdr_enc.error()));
        if (hdr_enc->empty())
            return fail<std::string>(errc::mime_parse_error, "Header value format error.", "Header is `" + hdr.first + "`.");

        header += hdr.first + HEADER_SEPARATOR_STR + hdr_enc->at(0) + codec::END_OF_LINE;
        header += fold_header_line(*hdr_enc);
    }

    return ok(std::move(header));
}


inline result<std::string> mime::format_content(bool dot_escape) const
{
    std::vector<std::string> content_lines;
    switch (encoding_)
    {
        case content_transfer_encoding_t::BASE_64:
        {
            std::string encoded;
            if (!content_.empty())
            {
                const auto encoded_size = ((content_.size() + 2) / 3) * 4;
                const auto limit = static_cast<std::size_t>(line_policy_);
                const auto line_chars = limit - (limit % 4);
                const auto breaks = line_chars == 0 ? 0 : encoded_size / line_chars;
                encoded.reserve(encoded_size + breaks * codec::END_OF_LINE.size() + codec::END_OF_LINE.size());
                detail::string_sink sink(encoded);
                base64_stream_encoder enc(limit, codec::END_OF_LINE);
                const auto* data = reinterpret_cast<const std::byte*>(content_.data());
                enc.update(std::span<const std::byte>(data, content_.size()), sink);
                enc.finalize(sink);
                encoded += codec::END_OF_LINE;
            }
            return ok(std::move(encoded));
        }

        case content_transfer_encoding_t::QUOTED_PRINTABLE:
        {
            quoted_printable qp(static_cast<std::string::size_type>(line_policy_), static_cast<std::string::size_type>(line_policy_));
            qp.strict_mode(strict_codec_mode_);
            auto enc_res = qp.encode(content_);
            if (!enc_res)
                return fail<std::string>(errc::mime_parse_error, "mime format error", detail::codec_error_message(enc_res.error()));
            content_lines = std::move(*enc_res);
            break;
        }

        // Strict 8bit allows octets 128-255, rejects a NUL, and folds to the line policy.
        case content_transfer_encoding_t::BIT_8:
        {
            bit8 b8(static_cast<std::string::size_type>(line_policy_), static_cast<std::string::size_type>(line_policy_));
            b8.strict_mode(strict_codec_mode_);
            auto enc_res = b8.encode(content_);
            if (!enc_res)
                return fail<std::string>(errc::mime_parse_error, "mime format error", detail::codec_error_message(enc_res.error()));
            content_lines = std::move(*enc_res);
            break;
        }

        // Strict 7bit rejects an octet above 127 and a NUL. The default mode still accepts received mail.
        case content_transfer_encoding_t::BIT_7:
        case content_transfer_encoding_t::NONE:
        {
            bit7 b7(static_cast<std::string::size_type>(line_policy_), static_cast<std::string::size_type>(line_policy_));
            b7.strict_mode(strict_codec_mode_);
            auto enc_res = b7.encode(content_);
            if (!enc_res)
                return fail<std::string>(errc::mime_parse_error, "mime format error", detail::codec_error_message(enc_res.error()));
            content_lines = std::move(*enc_res);
            break;
        }

        case content_transfer_encoding_t::BINARY:
        {
            std::string encoded;
            encoded.reserve(content_.size());
            if (!dot_escape)
                return ok(content_);

            for (std::size_t i = 0; i < content_.size(); ++i)
            {
                const bool at_line_start = (i == 0) ||
                    (i >= codec::END_OF_LINE.size() &&
                     content_.compare(i - codec::END_OF_LINE.size(), codec::END_OF_LINE.size(), codec::END_OF_LINE) == 0);
                if (at_line_start && static_cast<unsigned char>(content_[i]) == static_cast<unsigned char>(codec::DOT_CHAR))
                    encoded.push_back(codec::DOT_CHAR);
                encoded.push_back(content_[i]);
            }
            return ok(std::move(encoded));
        }

        // default encoding is seven bit, so no `default` clause
    }

    std::string content;
    std::size_t total = 0;
    for (const auto& s : content_lines)
        total += s.size() + codec::END_OF_LINE.size() + 1;
    content.reserve(total);
    for (const auto& s : content_lines)
    {
        if (dot_escape && !s.empty() && s[0] == codec::DOT_CHAR)
            content.push_back(codec::DOT_CHAR);
        content.append(s);
        content.append(codec::END_OF_LINE);
    }

    return ok(std::move(content));
}


inline result<std::string> mime::format_content_type() const
{
    std::string line;

    if (!content_type_literal_.empty())
    {
        line += CONTENT_TYPE_HEADER + HEADER_SEPARATOR_STR + content_type_literal_;
    }
    else if (content_type_.media_type() != media_type_t::NONE)
    {
        line += CONTENT_TYPE_HEADER + HEADER_SEPARATOR_STR + mime_type_as_str(content_type_.media_type()) + CONTENT_SUBTYPE_SEPARATOR +
            content_type_.media_subtype();
    }

    if (!line.empty())
    {
        const auto limit = static_cast<std::string::size_type>(line_policy_);
        auto column = [&line]() -> std::string::size_type
        {
            const auto pos = line.rfind('\n');
            if (pos == std::string::npos)
                return line.size();
            return line.size() - pos - 1;
        };
        auto append_parameter = [&](const std::string& rendered)
        {
            const auto used = column();
            const auto separator = ATTRIBUTES_SEPARATOR_STR.size();
            if (used + separator + rendered.size() <= limit)
                line += ATTRIBUTES_SEPARATOR_STR + rendered;
            else if (used + separator <= limit)
                line += ATTRIBUTES_SEPARATOR_STR + codec::END_OF_LINE + NEW_LINE_INDENT + rendered;
            else
                line += codec::END_OF_LINE + NEW_LINE_INDENT + ATTRIBUTES_SEPARATOR_STR + rendered;
        };

        for (const auto& [attr_name, attr_val] : content_type_.attributes())
        {
            if (attr_name == content_type_t::ATTR_BOUNDARY)
                append_parameter(attr_name + NAME_VALUE_SEPARATOR_STR + codec::QUOTE_CHAR + attr_val.buffer + codec::QUOTE_CHAR);
            else
            {
                const bool ascii_charset = attr_val.charset.empty()
                    || boost::iequals(attr_val.charset, codec::CHARSET_ASCII)
                    || boost::iequals(attr_val.charset, "US-ASCII");
                const bool token = std::all_of(attr_val.buffer.begin(), attr_val.buffer.end(), [](unsigned char ch)
                {
                    return std::isalnum(ch) || CONTENT_ATTR_ALPHABET.find(static_cast<char>(ch)) != std::string::npos;
                });
                if (!ascii_charset)
                {
                    percent pc(limit, limit);
                    const auto parts = pc.encode(attr_val.buffer, attr_val.charset);
                    if (parts.size() > 10)
                        return fail<std::string>(errc::mime_parse_error, "mime format error", "Attribute needs more than 10 continuations.");
                    if (parts.size() == 1)
                        append_parameter(attr_name + ATTRIBUTE_CONTINUATION_INDICATOR + NAME_VALUE_SEPARATOR_STR + parts.front());
                    else
                    {
                        for (std::size_t part_no = 0; part_no < parts.size(); ++part_no)
                        {
                            append_parameter(attr_name + ATTRIBUTE_CONTINUATION_INDICATOR + std::to_string(part_no)
                                + ATTRIBUTE_CONTINUATION_INDICATOR + NAME_VALUE_SEPARATOR_STR + parts[part_no]);
                        }
                    }
                }
                else if (!token || attr_val.buffer.find(codec::QUOTE_CHAR) != std::string::npos)
                    append_parameter(attr_name + NAME_VALUE_SEPARATOR_STR + codec::QUOTE_CHAR + attr_val.buffer + codec::QUOTE_CHAR);
                else
                    append_parameter(attr_name + NAME_VALUE_SEPARATOR_STR + attr_val.buffer);
            }
        }
        if (!name_.buffer.empty())
        {
            std::string attrs;
            MAILXX_TRY_ASSIGN(attrs, split_attributes(ATTRIBUTE_NAME, name_));
            line += ATTRIBUTES_SEPARATOR_STR + codec::END_OF_LINE + attrs;
        }
        line += codec::END_OF_LINE;
    }

    return ok(std::move(line));
}

inline result<std::string> mime::format_transfer_encoding() const
{
    std::string line;

    switch (encoding_)
    {
        case content_transfer_encoding_t::BASE_64:
            line += CONTENT_TRANSFER_ENCODING_HEADER + HEADER_SEPARATOR_STR + CONTENT_TRANSFER_ENCODING_BASE64 + codec::END_OF_LINE;
            break;

        case content_transfer_encoding_t::QUOTED_PRINTABLE:
            line += CONTENT_TRANSFER_ENCODING_HEADER + HEADER_SEPARATOR_STR + CONTENT_TRANSFER_ENCODING_QUOTED_PRINTABLE + codec::END_OF_LINE;
            break;

        case content_transfer_encoding_t::BIT_8:
            line += CONTENT_TRANSFER_ENCODING_HEADER + HEADER_SEPARATOR_STR + CONTENT_TRANSFER_ENCODING_BIT8 + codec::END_OF_LINE;
            break;

        case content_transfer_encoding_t::BIT_7:
            line += CONTENT_TRANSFER_ENCODING_HEADER + HEADER_SEPARATOR_STR + CONTENT_TRANSFER_ENCODING_BIT7 + codec::END_OF_LINE;
            break;

        case content_transfer_encoding_t::BINARY:
            line += CONTENT_TRANSFER_ENCODING_HEADER + HEADER_SEPARATOR_STR + CONTENT_TRANSFER_ENCODING_BINARY + codec::END_OF_LINE;
            break;

        // default is no transfer encoding specified
        case content_transfer_encoding_t::NONE:
        default:
            break;
    }

    return ok(std::move(line));
}


inline result<std::string> mime::format_content_disposition() const
{
    std::string disp;
    if (disposition_ == content_disposition_t::NONE)
        return ok(std::string());
    else if (disposition_ == content_disposition_t::ATTACHMENT)
        disp = CONTENT_DISPOSITION_ATTACHMENT;
    else if (disposition_ == content_disposition_t::INLINE)
        disp = CONTENT_DISPOSITION_INLINE;

    std::string attrs;
    MAILXX_TRY_ASSIGN(attrs, split_attributes(ATTRIBUTE_FILENAME, name_));
    return ok(CONTENT_DISPOSITION_HEADER + HEADER_SEPARATOR_STR + disp + ATTRIBUTES_SEPARATOR_STR + codec::END_OF_LINE + attrs +
        codec::END_OF_LINE);
}

inline result<std::string> mime::format_content_id() const
{
    if (content_id_.empty())
        return ok(std::string());
    std::string ids;
    MAILXX_TRY_ASSIGN(ids, format_many_ids(content_id_, CONTENT_ID_HEADER));
    return ok(CONTENT_ID_HEADER + HEADER_SEPARATOR_STR + std::move(ids));
}


inline std::string mime::fold_header_line(const std::vector<std::string>& headers) const
{
    std::string hdr_str;
    if (headers.size() > 1)
        for (auto h = headers.begin() + 1; h != headers.end(); h++)
            hdr_str += codec::SPACE_STR + codec::SPACE_STR + *h + codec::END_OF_LINE;
    return hdr_str;
}


/*
According to the RFC5322 section 2.2.3, unfolding removes any CRLF and the initial WSP character.
*/
inline result_void mime::parse_header()
{
    std::string line;
    for (const auto& hdr : parsed_headers_)
    {
        if (isspace(hdr[0]))
            // Folding header line.
            line += hdr.substr(1);
        else
        {
            if (!line.empty())
            {
                MAILXX_TRY(parse_header_line(line));
                line.clear();
            }
            line = hdr;
        }
    }
    if (!line.empty())
        MAILXX_TRY(parse_header_line(line));
    return ok();
}


inline result_void mime::parse_content()
{
    strip_body();
    auto codec_fail = [](const error_info& err) -> result_void
    {
        return fail_void(errc::mime_parse_error, "mime parse error", detail::codec_error_message(err));
    };

    switch (encoding_)
    {
        case content_transfer_encoding_t::BASE_64:
        {
            base64 b64(static_cast<std::string::size_type>(line_policy_), static_cast<std::string::size_type>(line_policy_));
            b64.strict_mode(strict_codec_mode_);
            auto decoded = b64.decode(parsed_body_);
            if (!decoded)
                return codec_fail(decoded.error());
            content_ = std::move(*decoded);
            break;
        }

        case content_transfer_encoding_t::QUOTED_PRINTABLE:
        {
            quoted_printable qp(static_cast<std::string::size_type>(line_policy_), static_cast<std::string::size_type>(line_policy_));
            qp.strict_mode(strict_codec_mode_);
            auto decoded = qp.decode(parsed_body_);
            if (!decoded)
                return codec_fail(decoded.error());
            content_ = std::move(*decoded);
            break;
        }

        case content_transfer_encoding_t::BIT_8:
        {
            bit8 b8(static_cast<std::string::size_type>(line_policy_), static_cast<std::string::size_type>(line_policy_));
            b8.strict_mode(strict_codec_mode_);
            auto decoded = b8.decode(parsed_body_);
            if (!decoded)
                return codec_fail(decoded.error());
            content_ = std::move(*decoded);
            break;
        }

        case content_transfer_encoding_t::BIT_7:
        case content_transfer_encoding_t::NONE:
        {
            bit7 b7(static_cast<std::string::size_type>(line_policy_), static_cast<std::string::size_type>(line_policy_));
            b7.strict_mode(strict_codec_mode_);
            auto decoded = b7.decode(parsed_body_);
            if (!decoded)
                return codec_fail(decoded.error());
            content_ = std::move(*decoded);
            break;
        }

        case content_transfer_encoding_t::BINARY:
        {
            binary b(static_cast<std::string::size_type>(line_policy_), static_cast<std::string::size_type>(line_policy_));
            b.strict_mode(strict_codec_mode_);
            content_ = b.decode(parsed_body_);
            break;
        }

        // Default encoding is seven bit, so no `default` clause.
    }

    return ok();
}


/*
Some of the headers cannot be empty by RFC, but still they can occur. Thus, parser strict mode has to be introduced; in case it's false, default
values are set. The following headers are recognized by the parser:
- `Content-Type` cannot be empty by RFC 2045 section 5. In case it's empty, default value `text/plain` can be set.
- `Content-Transfer-Encoding` is not mandatory RFC 2045, section 6.1. In case it's empty, it should be seven bit by default.
- `Content-Disposition` cannot be empty by RFC 2183, section 2. In case it's empty, consider it to be inline.

By RFC 2045 section 6.4, if an entity is of type Multipart, the content transfer encoding must be Seven Bit, Eight Bit or Binary.
*/
inline result_void mime::parse_header_line(const std::string& header_line)
{
    std::string header_name, header_value;
    MAILXX_TRY(parse_header_name_value(header_line, header_name, header_value));

    if (boost::algorithm::iequals(header_name, CONTENT_TYPE_HEADER))
    {
        media_type_t media_type;
        std::string media_subtype;
        attributes_t attributes;
        MAILXX_TRY(parse_content_type(header_value, media_type, media_subtype, attributes));
        MAILXX_TRY(merge_attributes(attributes));

        content_type_literal_.clear();
        content_type_ = content_type_t(media_type, boost::algorithm::to_lower_copy(media_subtype), attributes);
        attributes_t::iterator bound_it = attributes.find(content_type_t::ATTR_BOUNDARY);
        if (bound_it != attributes.end())
            content_type_.add_attribute(content_type_t::ATTR_BOUNDARY, bound_it->second.buffer);
        attributes_t::iterator charset_it = attributes.find(content_type_t::ATTR_CHARSET);
        if (charset_it != attributes.end())
            content_type_ = content_type_t(media_type, boost::algorithm::to_lower_copy(media_subtype), attributes, boost::algorithm::to_lower_copy(charset_it->second.buffer));
        attributes_t::iterator name_it = attributes.find(ATTRIBUTE_NAME);
        // name is set if not already set by content disposition
        if (name_it != attributes.end() && name_.buffer.empty())
            name_ = name_it->second;
    }
    else if (boost::algorithm::iequals(header_name, CONTENT_TRANSFER_ENCODING_HEADER))
    {
        attributes_t attributes;
        MAILXX_TRY(parse_content_transfer_encoding(header_value, encoding_, attributes));
    }
    else if (boost::algorithm::iequals(header_name, CONTENT_DISPOSITION_HEADER))
    {
        attributes_t attributes;
        MAILXX_TRY(parse_content_disposition(header_value, disposition_, attributes));
        MAILXX_TRY(merge_attributes(attributes));

        // filename is stored no matter if name is already set by content type
        attributes_t::iterator filename_it = attributes.find(ATTRIBUTE_FILENAME);
        if (filename_it != attributes.end())
            name_ = filename_it->second;
    }
    else if (boost::algorithm::iequals(header_name, CONTENT_ID_HEADER))
    {
        std::vector<std::string> ids;
        MAILXX_TRY_ASSIGN(ids, parse_many_ids(header_value));
        if (!ids.empty())
            content_id_ = ids[0];
    }
    else
    {
        custom_headers_.insert(std::make_pair(header_name, header_value));
    }

    return ok();
}


inline result_void mime::parse_header_name_value(const std::string& header_line, std::string& header_name,
    std::string& header_value) const
{
    std::string::size_type colon_pos = header_line.find(HEADER_SEPARATOR_CHAR);
    if (colon_pos == std::string::npos)
        return fail_void(errc::mime_parse_error, "Parsing failure of header line.", "Header line is `" + header_line + "`.");

    header_name = header_line.substr(0, colon_pos);
    boost::algorithm::trim(header_name);
    header_value = header_line.substr(colon_pos + 1);
    boost::algorithm::trim(header_value);

    if (header_name.empty())
        return fail_void(errc::mime_parse_error, "Parsing failure, header name empty.",
            "Header line parsed is `" + header_line + "`.");
    detail::smatch m;
    if (!detail::regex_match(header_name, m, HEADER_NAME_REGEX))
        return fail_void(errc::mime_parse_error, "Format failure of the header name.",
            "Header line parsed is `" + header_line + "`.");

    if (header_value.empty())
    {
        if (strict_mode_)
            return fail_void(errc::mime_parse_error, "Parsing failure, header value empty.",
                "Header line parsed is `" + header_line + "`.");
        else
            return ok();
    }

    if (strict_mode_)
    {
        for (unsigned char ch : header_value)
        {
            if (ch > 127)
                return fail_void(errc::mime_parse_error, "Format failure of the header value",
                    "Header value is `" + header_value + "`.");
        }
    }

    if (!codec::is_utf8_string(header_value) && !detail::regex_match(header_value, m, HEADER_VALUE_REGEX))
        return fail_void(errc::mime_parse_error, "Format failure of the header value",
            "Header value is `" + header_value + "`.");

    return ok();
}


inline result_void mime::parse_content_type(const std::string& content_type_hdr, media_type_t& media_type,
    std::string& media_subtype, attributes_t& attributes) const
{
    std::string header_value;
    MAILXX_TRY(parse_header_value_attributes(content_type_hdr, header_value, attributes));
    std::string media_type_s;
    // flag if media type or subtype is being parsed
    bool is_media_type = true;
    for (auto ch : header_value)
    {
        if (ch == CONTENT_SUBTYPE_SEPARATOR)
        {
            MAILXX_TRY_ASSIGN(media_type, mime_type_as_enum(media_type_s));
            is_media_type = false;
        }
        else if (!isalpha(ch) && !isdigit(ch) && CONTENT_ATTR_ALPHABET.find(ch) == std::string::npos)
        {
            return fail_void(errc::mime_parse_error, "Parsing content type value failure.",
                "Header content type header is `" + content_type_hdr + "`.");
        }
        else if (is_media_type)
        {
            media_type_s += ch;
        }
        else if (!is_media_type)
        {
            media_subtype += ch;
        }
    }

    return ok();
}


inline result_void mime::parse_content_transfer_encoding(const std::string& transfer_encoding_hdr,
    content_transfer_encoding_t& encoding, attributes_t& attributes) const
{
    std::string header_value;
    MAILXX_TRY(parse_header_value_attributes(transfer_encoding_hdr, header_value, attributes));

    if (boost::algorithm::iequals(header_value, CONTENT_TRANSFER_ENCODING_BASE64))
        encoding = content_transfer_encoding_t::BASE_64;
    else if (boost::algorithm::iequals(header_value, CONTENT_TRANSFER_ENCODING_QUOTED_PRINTABLE))
        encoding = content_transfer_encoding_t::QUOTED_PRINTABLE;
    else if (boost::algorithm::iequals(header_value, CONTENT_TRANSFER_ENCODING_BIT7))
        encoding = content_transfer_encoding_t::BIT_7;
    else if (boost::algorithm::iequals(header_value, CONTENT_TRANSFER_ENCODING_BIT8))
        encoding = content_transfer_encoding_t::BIT_8;
    else if (boost::algorithm::iequals(header_value, CONTENT_TRANSFER_ENCODING_BINARY))
        encoding = content_transfer_encoding_t::BINARY;
    else if (strict_mode_)
        return fail_void(errc::mime_parse_error, "Parsing content transfer encoding failure.",
            "Content transfer header is `" + transfer_encoding_hdr + "`.");
    else
        encoding = content_transfer_encoding_t::BIT_7;

    return ok();
}


inline result_void mime::parse_content_disposition(const std::string& content_disp_hdr,
    content_disposition_t& disposition, attributes_t& attributes) const
{
    std::string header_value;
    MAILXX_TRY(parse_header_value_attributes(content_disp_hdr, header_value, attributes));
    if (boost::algorithm::iequals(header_value, CONTENT_DISPOSITION_ATTACHMENT))
        disposition = content_disposition_t::ATTACHMENT;
    else if (boost::algorithm::iequals(header_value, CONTENT_DISPOSITION_INLINE))
        disposition = content_disposition_t::INLINE;
    else
    {
        if (strict_mode_)
            return fail_void(errc::mime_parse_error, "Parsing content disposition failure.",
                "Content disposition header is `" + content_disp_hdr + "`.");
        else
            disposition = content_disposition_t::ATTACHMENT;
    }

    return ok();
}


/*
Implementation goes by using state machine. Diagram is shown in graphviz dot language:
```
digraph header_value_attributes
{
    rankdir=LR;
    node [shape = box];

    begin -> begin [label="space"];
    begin -> value [label="alphanumeric"];
    value -> value [label="token"];
    value -> attrbegin [label="semicolon"];
    attrbegin -> attrbegin [label="space"];
    attrbegin -> attrname [label="token"];
    attrname -> attrname [label="token"];
    attrname -> preequal [label="space" style="dashed"]
    preequal [style="dashed"];
    preequal -> attrsep [label="equal_sign"];
    preequal -> preequal [label="space" style="dashed"];
    attrsep -> postequal [label="space" style="dashed"]
    postequal [style="dashed"];
    postequal -> qattrvaluebegin [label="quote"];
    postequal -> attrvaluebegin [label="token"];
    postequal -> postequal [label="space" style="dashed"];
    qattrvaluebegin -> qattrvaluebegin [label="qtext"];
    qattrvaluebegin -> qattrvaluebegin [label="backslash" style="dashed"];
    qattrvaluebegin -> attrvalueend [label="quote"];
    attrvaluebegin -> attrvaluebegin [label="token"];
    attrvaluebegin -> attrvaluebegin [label="backslash" style="dashed"];
    attrvaluebegin -> attrvalueend [label="space"];
    attrvaluebegin -> attrbegin [label="semicolon"];
    attrvalueend -> attrbegin [label="semicolon"];
    attrvalueend -> end [label="eol"];
    attrvalueend -> attrvalueend [label="space"];
}
```
For details see [rfc 2045, section 5.1].
*/
inline result_void mime::parse_header_value_attributes(const std::string& header, std::string& header_value,
    attributes_t& attributes) const
{
    enum class state_t {BEGIN, VALUE, ATTR_BEGIN, ATTR_NAME, PRE_EQUAL, ATTR_SEP, POST_EQUAL, QATTR_VALUE_BEGIN, ATTR_VALUE_BEGIN, ATTR_VALUE_END, END};
    state_t state = state_t::BEGIN;
    std::string attribute_name, attribute_value;

    std::size_t char_pos = 0;
    for (auto ch = header.begin(); ch != header.end(); ch++, char_pos++)
    {
        switch (state)
        {
            case state_t::BEGIN:
                if (isspace(*ch))
                    ;
                else if (isalpha(*ch) || isdigit(*ch))
                {
                    state = state_t::VALUE;
                    header_value += *ch;
                }
                else
                    return fail_void(errc::mime_parse_error, "Parsing header value error.",
                        "Syntax error at character `" + std::string(1, *ch) + "`, at position " + std::to_string(char_pos)
                        + ".\nHeader is `" + header + "`.");
                break;

            case state_t::VALUE:
                if (isalpha(*ch) || isdigit(*ch) || CONTENT_HEADER_VALUE_ALPHABET.find(*ch) != std::string::npos)
                    header_value += *ch;
                else if (*ch == ATTRIBUTES_SEPARATOR_CHAR)
                    state = state_t::ATTR_BEGIN;
                else
                    return fail_void(errc::mime_parse_error, "Parsing header value error.",
                        "Syntax error at character `" + std::string(1, *ch) + "`, at position " + std::to_string(char_pos)
                        + ".\nHeader is `" + header + "`.");
                break;

            case state_t::ATTR_BEGIN:
                if (std::isspace(static_cast<unsigned char>(*ch)))
                    ;
                else if (isalpha(*ch) || isdigit(*ch) || CONTENT_ATTR_ALPHABET.find(*ch) != std::string::npos)
                {
                    state = state_t::ATTR_NAME;
                    attribute_name += *ch;
                }
                else
                    return fail_void(errc::mime_parse_error, "Parsing attribute name error.",
                        "Syntax error at character `" + std::string(1, *ch) + "`, at position " + std::to_string(char_pos)
                        + ".\nHeader is `" + header + "`.");
                break;

            case state_t::ATTR_NAME:
                if (isalpha(*ch) || isdigit(*ch) || CONTENT_ATTR_ALPHABET.find(*ch) != std::string::npos)
                    attribute_name += *ch;
                else if (std::isspace(static_cast<unsigned char>(*ch)) && !strict_mode_)
                    state = state_t::PRE_EQUAL;
                else if (*ch == NAME_VALUE_SEPARATOR_CHAR)
                    state = state_t::ATTR_SEP;
                else
                    return fail_void(errc::mime_parse_error, "Parsing attribute name error.",
                        "Syntax error at character `" + std::string(1, *ch) + "`, at position " + std::to_string(char_pos)
                        + ".\nHeader is `" + header + "`.");
                break;

            case state_t::PRE_EQUAL:
                if (std::isspace(static_cast<unsigned char>(*ch)) && !strict_mode_)
                    ;
                else if (*ch == NAME_VALUE_SEPARATOR_CHAR)
                    state = state_t::ATTR_SEP;
                else
                    return fail_void(errc::mime_parse_error, "Parsing attribute name error.",
                        "Syntax error at character `" + std::string(1, *ch) + "`, at position " + std::to_string(char_pos)
                        + ".\nHeader is `" + header + "`.");
                break;

            case state_t::ATTR_SEP:
                if (std::isspace(static_cast<unsigned char>(*ch)) && !strict_mode_)
                    state = state_t::POST_EQUAL;
                else if (*ch == codec::QUOTE_CHAR)
                    state = state_t::QATTR_VALUE_BEGIN;
                else if (isalpha(*ch) || isdigit(*ch) || CONTENT_ATTR_ALPHABET.find(*ch) != std::string::npos)
                {
                    state = state_t::ATTR_VALUE_BEGIN;
                    attribute_value += *ch;
                }
                else
                    return fail_void(errc::mime_parse_error, "Parsing attribute value error.",
                        "Syntax error at character `" + std::string(1, *ch) + "`, at position " + std::to_string(char_pos)
                        + ".\nHeader is `" + header + "`.");
                break;

            case state_t::POST_EQUAL:
                if (std::isspace(static_cast<unsigned char>(*ch)) && !strict_mode_)
                    ;
                else if (*ch == codec::QUOTE_CHAR)
                    state = state_t::QATTR_VALUE_BEGIN;
                else if (isalpha(*ch) || isdigit(*ch) || CONTENT_ATTR_ALPHABET.find(*ch) != std::string::npos)
                {
                    state = state_t::ATTR_VALUE_BEGIN;
                    attribute_value += *ch;
                }
                else
                    return fail_void(errc::mime_parse_error, "Parsing attribute value error.",
                        "Syntax error at character `" + std::string(1, *ch) + "` at position " + std::to_string(char_pos)
                        + ".\nHeader is `" + header + "`.");
                break;

            case state_t::QATTR_VALUE_BEGIN:
                if (isalpha(*ch) || isdigit(*ch) || QTEXT.find(*ch) != std::string::npos)
                    attribute_value += *ch;
                else if (!strict_mode_ && *ch == codec::BACKSLASH_CHAR)
                    attribute_value += *ch;
                else if (*ch == codec::QUOTE_CHAR)
                    state = state_t::ATTR_VALUE_END;
                else
                    return fail_void(errc::mime_parse_error, "Parsing attribute value error.",
                        "Syntax error at character `" + std::string(1, *ch) + "` at position " + std::to_string(char_pos)
                        + ".\nHeader is `" + header + "`.");
                if (ch == header.end() - 1)
                {
                    attributes[attribute_name] = attribute_value;
                }
                break;

            case state_t::ATTR_VALUE_BEGIN:
                if (isalpha(*ch) || isdigit(*ch) || CONTENT_ATTR_ALPHABET.find(*ch) != std::string::npos)
                    attribute_value += *ch;
                else if (!strict_mode_ && *ch == codec::BACKSLASH_CHAR)
                    attribute_value += *ch;
                else if (std::isspace(static_cast<unsigned char>(*ch)))
                    state = state_t::ATTR_VALUE_END;
                else if (*ch == ATTRIBUTES_SEPARATOR_CHAR)
                {
                    state = state_t::ATTR_BEGIN;
                    attributes[attribute_name] = attribute_value;
                    attribute_name.clear();
                    attribute_value.clear();
                }
                else
                    return fail_void(errc::mime_parse_error, "Parsing attribute value error.",
                        "Syntax error at character `" + std::string(1, *ch) + "` at position " + std::to_string(char_pos)
                        + ".\nHeader is `" + header + "`.");
                if (ch == header.end() - 1)
                {
                    attributes[attribute_name] = attribute_value;
                }
                break;

            case state_t::ATTR_VALUE_END:
            {
                attributes[attribute_name] = attribute_value;
                attribute_name.clear();
                attribute_value.clear();

                if (std::isspace(static_cast<unsigned char>(*ch)))
                    ;
                else if (*ch == ATTRIBUTES_SEPARATOR_CHAR)
                    state = state_t::ATTR_BEGIN;
                else
                    return fail_void(errc::mime_parse_error, "Parsing attribute value error.",
                        "Syntax error at character `" + std::string(1, *ch) + "` at position " + std::to_string(char_pos)
                        + ".\nHeader is `" + header + "`.");
                break;
            }

            case state_t::END:
                return ok();
        }
    }

    return ok();
}


inline result<std::string> mime::split_attributes(const std::string& attr_name, const string_t& attr_value) const
{
    // For the continuation like `filename*0=UTF-8'en-us'C%3A\\Program%20Files\\; ` there are five characters for the charset and two single quotes, because the
    // language is not supported. There are in addition the equal. In total, this is nine characters.
    const std::string::size_type CHARSET_LANG_EQ_SC = 9;
    // Attribute name can be at most 10 parts enumerated from 0 to 9, with the continuation mark in between, so it adds two more characters to the line length.
    const std::string::size_type PART_MARK = 2;
    const std::string::size_type line1_policy = static_cast<std::string::size_type>(line_policy_) - (attr_name.length() + PART_MARK) - CHARSET_LANG_EQ_SC -
        ATTRIBUTES_SEPARATOR_STR.length();
    // Deduce two tab characters for the folding and two for double quotes.
    const std::string::size_type FOLD_QUOTES = 4;
    const std::string::size_type line_policy = static_cast<std::string::size_type>(line_policy_) - (attr_name.length() + PART_MARK) - FOLD_QUOTES -
        ATTRIBUTES_SEPARATOR_STR.length();
    std::vector<std::string> attr_parts;

    if (attr_value.codec_type == codec::codec_t::ASCII)
    {
        bit7 b7(line1_policy, line_policy);
        auto parts_res = b7.encode(attr_value.buffer);
        if (!parts_res)
            return fail<std::string>(errc::mime_parse_error, "mime format error", detail::codec_error_message(parts_res.error()));
        attr_parts = std::move(*parts_res);
    }
    else if (attr_value.codec_type == codec::codec_t::QUOTED_PRINTABLE || attr_value.codec_type == codec::codec_t::BASE64)
    {
        q_codec qc(line1_policy, line_policy);
        auto parts_res = qc.encode(attr_value.buffer, attr_value.charset, attr_value.codec_type);
        if (!parts_res)
            return fail<std::string>(errc::mime_parse_error, "mime format error", detail::codec_error_message(parts_res.error()));
        attr_parts = std::move(*parts_res);
    }
    else if (attr_value.codec_type == codec::codec_t::PERCENT)
    {
        percent pc(line1_policy, line_policy);
        attr_parts = pc.encode(attr_value.buffer, attr_value.charset);
    }
    else
    {
        return fail<std::string>(errc::mime_parse_error, "mime format error", "Attribute codec not supported.");
    }

    // Attribute name can be at most 10 parts enumerated from 0 to 9.
    const std::vector<std::string>::size_type MAX_PARTS = 10;
    if (attr_parts.size() > MAX_PARTS)
        return fail<std::string>(errc::mime_parse_error, "mime format error", "Attribute needs more than 10 continuations.");

    // Only one part means there is no continuation.
    if (attr_parts.size() == 1)
    {
        std::string attr_str = NEW_LINE_INDENT + attr_name;
        if (attr_value.codec_type == codec::codec_t::PERCENT)
            attr_str += ATTRIBUTE_CONTINUATION_INDICATOR + codec::EQUAL_CHAR + attr_parts.at(0);
        else
            attr_str += codec::EQUAL_CHAR + codec::QUOTE_STR + attr_parts.at(0) + codec::QUOTE_STR;
        return ok(std::move(attr_str));
    }

    // All parts as continuations.

    std::vector<std::string>::size_type part_no = 0;
    std::string attrs;
    for (part_no = 0; part_no < attr_parts.size(); part_no++)
    {
        attrs += NEW_LINE_INDENT + attr_name + ATTRIBUTE_CONTINUATION_INDICATOR + std::to_string(part_no);
        if (attr_value.codec_type == codec::codec_t::PERCENT)
            attrs += ATTRIBUTE_CONTINUATION_INDICATOR + codec::EQUAL_CHAR + attr_parts.at(part_no);
        else
            attrs += codec::EQUAL_CHAR + codec::QUOTE_STR + attr_parts.at(part_no) + codec::QUOTE_STR;
        if (part_no != attr_parts.size() - 1)
            attrs += ATTRIBUTES_SEPARATOR_STR + codec::END_OF_LINE;
    }

    return ok(std::move(attrs));
}


inline result_void mime::merge_attributes(attributes_t& attributes) const
{
    std::map<std::string, std::map<int, string_t>> attribute_parts;
    for (auto attr = attributes.begin(); attr != attributes.end(); )
    {
        auto full_attr_name = attr->first;
        auto attr_value = attr->second;
        std::string::size_type asterisk_pos = full_attr_name.find(ATTRIBUTE_CONTINUATION_INDICATOR);
        // If no continuation indicator is found, then only one part is present, i.e. no continuation.
        int attr_part = 1;
        std::string attr_name = full_attr_name;
        if (asterisk_pos != std::string::npos)
        {
            attr_name = full_attr_name.substr(0, asterisk_pos);
            const auto tail = std::string_view(full_attr_name).substr(asterisk_pos + 1);
            std::string_view digits = tail;
            if (!digits.empty() && digits.back() == '*')
                digits.remove_suffix(1);
            if (!digits.empty())
            {
                int part_value = 0;
                auto [ptr, ec] = std::from_chars(digits.data(), digits.data() + digits.size(), part_value);
                if (ec != std::errc{} || ptr != digits.data() + digits.size() || part_value < 0)
                    return fail_void(errc::mime_parse_error, "Parsing attribute name error.",
                        "Attribute name is `" + attr_name + "`.");
                attr_part = part_value;
            }
            else
                attr_part = 0;
        }
        attribute_parts[attr_name][attr_part] = attr_value;
        attr = attributes.erase(attr);
    }

    for (auto attr = attribute_parts.begin(); attr != attribute_parts.end(); attr++)
    {
        std::string attr_name = attr->first;
        if (attr->second.size() > 10)
            return fail_void(errc::mime_parse_error, "Parsing attribute error.",
                "Attribute name is `" + attr_name + "`.");
        if (attr->second.size() > 1)
        {
            int expected = 0;
            for (const auto& part : attr->second)
            {
                if (part.first != expected)
                    return fail_void(errc::mime_parse_error, "Parsing attribute error.",
                        "Attribute name is `" + attr_name + "`.");
                ++expected;
            }
        }
        string_t attr_value;
        for (auto part = attr->second.begin(); part != attr->second.end(); part++)
        {
            // Take the charset from the first attribute part, or set it to ASCII if not available.
            // In case the other parts have the charset set, they are ignored.
            if (attr_value.charset.empty())
            {
                if (!part->second.charset.empty())
                    attr_value.charset = part->second.charset;
                else
                    attr_value.charset = codec::CHARSET_ASCII;
            }
            attr_value += part->second;
        }
        string_t decoded;
        MAILXX_TRY_ASSIGN(decoded, decode_value_attribute(attr_value.buffer));
        attributes[attr_name] = std::move(decoded);
    }

    return ok();
}


inline result<string_t> mime::decode_value_attribute(const std::string& attr_value) const
{
    if (attr_value.empty())
        return ok(string_t());

    // percent decoding

    std::size_t charset_pos = attr_value.find(codec::ATTRIBUTE_CHARSET_SEPARATOR);
    if (charset_pos != std::string::npos)
    {
        std::size_t language_pos = attr_value.find(codec::ATTRIBUTE_CHARSET_SEPARATOR, charset_pos + 1);
        if (language_pos == std::string::npos)
            return fail<string_t>(errc::mime_parse_error, "Parsing attribute value error.",
                "No language parameter in the value `" + attr_value + "`.");

        percent pct(static_cast<std::string::size_type>(line_policy_), static_cast<std::string::size_type>(line_policy_));
        auto decoded = pct.decode(attr_value.substr(language_pos + 1));
        if (!decoded)
            return fail<string_t>(errc::mime_parse_error, "Parsing attribute value error.",
                detail::codec_error_message(decoded.error()));
        return ok(string_t(std::move(*decoded), attr_value.substr(0, charset_pos), codec::codec_t::PERCENT));
    }

    // Q decoding

    q_codec qc(static_cast<std::string::size_type>(line_policy_), static_cast<std::string::size_type>(line_policy_));
    auto av_res = qc.check_decode(attr_value);
    if (!av_res)
        return fail<string_t>(errc::mime_parse_error, "Parsing attribute value error.",
            detail::codec_error_message(av_res.error()));
    auto av = std::move(*av_res);
    return ok(string_t(std::get<0>(av), std::get<1>(av), std::get<2>(av)));
}


inline std::string mime::mime_type_as_str(media_type_t media_type_val) const
{
    std::string mime_str;
    switch (media_type_val)
    {
        case media_type_t::TEXT:
            mime_str = "text";
            break;

        case media_type_t::IMAGE:
            mime_str = "image";
            break;

        case media_type_t::AUDIO:
            mime_str = "audio";
            break;

        case media_type_t::VIDEO:
            mime_str = "video";
            break;

        case media_type_t::APPLICATION:
            mime_str = "application";
            break;

        case media_type_t::MULTIPART:
            mime_str = "multipart";
            break;

        case media_type_t::MESSAGE:
            mime_str = "message";
            break;
        default:
            break;
    }
    return mime_str;
}


inline result<mime::media_type_t> mime::mime_type_as_enum(const std::string& media_type_val) const
{
    media_type_t media_type = media_type_t::NONE;
    if (boost::algorithm::iequals(media_type_val, "text"))
        media_type = media_type_t::TEXT;
    else if (boost::algorithm::iequals(media_type_val, "image"))
        media_type = media_type_t::IMAGE;
    else if (boost::algorithm::iequals(media_type_val, "audio"))
        media_type = media_type_t::AUDIO;
    else if (boost::algorithm::iequals(media_type_val, "video"))
        media_type = media_type_t::VIDEO;
    else if (boost::algorithm::iequals(media_type_val, "application"))
        media_type = media_type_t::APPLICATION;
    else if (boost::algorithm::iequals(media_type_val, "multipart"))
        media_type = media_type_t::MULTIPART;
    else if (boost::algorithm::iequals(media_type_val, "message"))
        media_type = media_type_t::MESSAGE;
    else if (strict_mode_)
        return fail<media_type_t>(errc::mime_parse_error, "Bad media type.",
            "Given media type is `" + media_type_val + "`.");
    return ok(media_type);
}


inline void mime::strip_body()
{
    while (!parsed_body_.empty())
        if (parsed_body_.back().empty())
            parsed_body_.pop_back();
        else
            break;
}

} // namespace mailxx
