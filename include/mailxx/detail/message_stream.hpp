#pragma once

#include <algorithm>
#include <array>
#include <limits>
#include <memory>
#include <span>
#include <vector>

#include <mailxx/detail/asio_decl.hpp>
#include <mailxx/mime/message.hpp>

namespace mailxx::detail
{

// Keep the headers and formatted text once. Attachment sources are borrowed
// from the message for the lifetime of the enclosing send/append operation.
class message_stream final : private output_sink
{
    static constexpr std::size_t block_size = 16 * 1024;

    struct segment
    {
        std::string text;
        const attachment_source* source = nullptr;
        bool base64 = false;
        std::size_t width = 0;
        std::uint64_t bytes = 0;
#if defined(MAILXX_HAS_ASIO_FILE)
        std::unique_ptr<asio::random_access_file> file;
#endif
    };

public:
    asio::awaitable<result_void> prepare(const message& msg)
    {
        segments_.clear();
        segments_.emplace_back();
        size_ = 0;
        has_8bit_ = false;
        message_format_options_t opts;
        opts.dot_escape = false;
        opts.add_bcc_header = false;
        MAILXX_CO_TRY_VOID(msg.format_to(*this, opts));

        for (auto& part : segments_)
        {
            MAILXX_CO_TRY_VOID(add_size(part.text.size()));
            has_8bit_ |= has_8bit(part.text);
            if (!part.source)
                continue;
            const auto& src = *part.source;
            if (src.kind == source_kind::file_path)
            {
#if defined(MAILXX_HAS_ASIO_FILE)
                auto executor = co_await asio::this_coro::executor;
                try
                {
                    part.file = std::make_unique<asio::random_access_file>(executor);
                }
                catch (const asio::system_error& error)
                {
                    // For example, a Linux sandbox may deny io_uring setup.
                    co_return fail_void(errc::file_io_unavailable, "Cannot initialize Asio file I/O.",
                        src.path, error.code());
                }
                // Asio exposes open and size only as synchronous metadata
                // operations. Only these run on the metadata executor.
                static asio::thread_pool metadata(2);
                MAILXX_CO_TRY_VOID(co_await asio::co_spawn(metadata, open_file(part), asio::use_awaitable));
#else
                co_return fail_void(errc::file_io_unavailable, "Asio file support is unavailable.", src.path);
#endif
            }
            else
                part.bytes = src.bytes.size();

            if (!part.base64)
            {
                MAILXX_CO_TRY_VOID(add_size(part.bytes));
                // A raw file may contain 8-bit bytes. Avoid a second read.
                has_8bit_ |= src.kind == source_kind::file_path || has_8bit(src.bytes);
                continue;
            }

            // Base64 folds before the next quartet. The MIME formatter
            // already supplied the trailing CRLF in the next text segment.
            const auto groups = part.bytes / 3 + (part.bytes % 3 != 0);
            if (groups > std::numeric_limits<std::size_t>::max() / 4)
                co_return fail_void(errc::mime_parse_error, "Encoded attachment is too large.");
            const auto encoded = groups * 4;
            MAILXX_CO_TRY_VOID(add_size(encoded));
            if (part.width && encoded)
                MAILXX_CO_TRY_VOID(add_size(2 * ((encoded - 1) / part.width)));
        }
        co_return ok();
    }

    [[nodiscard]] std::size_t size() const noexcept { return size_; }
    [[nodiscard]] bool has_8bit() const noexcept { return has_8bit_; }

    // The writer is awaited before reusing a block. Slow peers naturally
    // suspend the next file read without blocking the executor.
    template<typename Writer>
    asio::awaitable<result_void> write_to(Writer writer)
    {
        std::array<char, block_size> input;
        std::string encoded;
        string_sink sink(encoded);
        for (auto& part : segments_)
        {
            std::string_view text = part.text;
            while (!text.empty())
            {
                const auto block = text.substr(0, block_size);
                MAILXX_TRY_CO_AWAIT(writer(block));
                text.remove_prefix(block.size());
            }
            if (!part.source)
                continue;
            base64_stream_encoder encoder(part.width);
            for (std::uint64_t offset = 0; offset < part.bytes;)
            {
                const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(block_size, part.bytes - offset));
                std::string_view block;
#if defined(MAILXX_HAS_ASIO_FILE)
                if (part.file)
                {
                    auto [ec, count] = co_await part.file->async_read_some_at(offset, asio::buffer(input.data(), n),
                        asio::use_nothrow_awaitable);
                    if (ec || count == 0)
                    {
                        const auto code = ec == asio::error::operation_aborted ? errc::net_cancelled : errc::file_io_failed;
                        co_return fail_void(code, "Attachment read failed.", part.source->path, ec);
                    }
                    block = std::string_view(input.data(), count);
                }
                else
#endif
                    block = std::string_view(part.source->bytes).substr(static_cast<std::size_t>(offset), n);

                offset += block.size();
                if (part.base64)
                {
                    encoded.clear();
                    encoder.update(std::as_bytes(std::span(block)), sink);
                    if (offset == part.bytes)
                        encoder.finalize(sink);
                    block = encoded;
                }
                if (!block.empty())
                    MAILXX_TRY_CO_AWAIT(writer(block));
            }
        }
        co_return ok();
    }

private:
#if defined(MAILXX_HAS_ASIO_FILE)
    static asio::awaitable<result_void> open_file(segment& part)
    {
        asio::error_code ec;
        part.file->open(part.source->path, asio::random_access_file::read_only, ec);
        if (ec)
            co_return fail_void(errc::file_io_failed, "Cannot open attachment.", part.source->path, ec);
        part.bytes = part.file->size(ec);
        if (ec)
            co_return fail_void(errc::file_io_failed, "Cannot determine attachment size.", part.source->path, ec);
        co_return ok();
    }
#endif

    static bool has_8bit(std::string_view bytes)
    {
        return std::any_of(bytes.begin(), bytes.end(), [](unsigned char ch) { return ch > 127; });
    }

    result_void add_size(std::uint64_t count)
    {
        if (count > std::numeric_limits<std::size_t>::max() - size_)
            return fail_void(errc::mime_parse_error, "Message is too large.");
        size_ += static_cast<std::size_t>(count);
        return ok();
    }

    void write(std::string_view chunk) override { segments_.back().text.append(chunk); }

    bool defer_attachment(const attachment_source& source, bool base64, std::size_t width) override
    {
        auto& part = segments_.back();
        part.source = &source;
        part.base64 = base64;
        part.width = width - width % 4;
        segments_.emplace_back();
        return true;
    }

    std::vector<segment> segments_;
    std::size_t size_ = 0;
    bool has_8bit_ = false;
};

} // namespace mailxx::detail
