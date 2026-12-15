# mailxx

![C++](https://img.shields.io/badge/C++-23-blue)
[![License](https://img.shields.io/badge/License-MIT-darkgreen)](LICENSE)
![FreeBSD](https://img.shields.io/badge/OS-FreeBSD-870000)
![Linux](https://img.shields.io/badge/OS-Linux-870000)
![Windows](https://img.shields.io/badge/OS-Windows-870000)
![macOS](https://img.shields.io/badge/OS-macOS-870000)

**mailxx** is a modern, header-only C++23 library for email protocols (SMTP, IMAP, POP3) with full async/await support using coroutines.

## ✨ Key Features

- **Header-only**: Use the exported CMake target to inherit dependencies
- **Modern C++23**: Leverages coroutines and std::expected
- **Async/Await**: Native coroutine support with `co_await` for non-blocking I/O
- **Connection Pooling**: Built-in connection pool with automatic reconnection
- **Rate Limiting**: Token bucket algorithm for API rate limiting
- **Flexible Asio**: Works with both Boost.Asio and standalone Asio
- **Real-World Validation CLI**: Bundled `CLI11` executable for SMTP / IMAP / POP3 field testing with verbose logs
- **Explicit Low-Level I/O**: Borrowed-view vs owned-buffer write APIs without hidden ownership guesses

## 📧 Protocol Support

| Protocol | Coverage | Key Features |
|----------|----------|--------------|
| **SMTP** | Submission client | PIPELINING, SIZE, 8BITMIME, SMTPUTF8, DSN, CHUNKING (`BDAT` on `send_frozen`), AUTH (PLAIN, LOGIN, XOAUTH2), STARTTLS |
| **IMAP** | Core client | CAPABILITY, LOGIN/PLAIN/XOAUTH2, LIST, LSUB, SUBSCRIBE, STATUS, SELECT, SEARCH, FETCH, ENVELOPE, BODYSTRUCTURE, IDLE, MOVE, UID EXPUNGE, UNSELECT, CONDSTORE, QRESYNC, COMPRESS, UTF8=ACCEPT, NAMESPACE, QUOTA, SORT, THREAD, COPY, CREATE |
| **POP3** | Core client | UIDL, TOP, STAT, LIST, USER/PASS, PLAIN, LOGIN, APOP, XOAUTH2 |

## 🚀 Quick Start

### Installation

mailxx is header-only. Link the CMake target `mailxx::mailxx` to inherit the include paths, compile definitions and dependencies.

```bash
git clone https://github.com/sguinebert/mailxx.git
cmake -S mailxx -B build -Dmailxx_BUILD_TESTS=OFF -Dmailxx_BUILD_EXAMPLES=OFF -Dmailxx_BUILD_DOCUMENTATION=OFF
cmake --install build --prefix "$HOME/.local"
```

### Requirements

- CMake 3.28+ and a C++23 toolchain with `std::expected` and the C++20 time zone database.
- Boost 1.81+ with Boost.Regex and Boost.Asio. Define `MAILXX_USE_STANDALONE_ASIO` and provide standalone Asio headers to switch the networking backend.
- OpenSSL and threads. Zlib enables IMAP compression when available at configure time.
- On Linux install pkg-config and liburing development headers. The CMake target enables Asio's io_uring backend for file transfers. The running kernel must allow io_uring for these transfers.
- On macOS the CI build uses Homebrew GCC. With Asio builds that lack native file support, use in-memory attachments. SMTP submission and IMAP APPEND return `errc::file_io_unavailable` for file paths.

### Compose and send

```cpp
#include <mailxx/mailxx.hpp>

mailxx::asio::awaitable<void> send_invoice(mailxx::asio::io_context& io, std::string password)
{
    auto msg = mailxx::message_builder()
        .from("Alice", "alice@example.com")
        .to("bob@example.com")
        .subject("Invoice")
        .text("Your invoice is attached.")
        .html("<p>Your invoice is attached.</p>")
        .attach("invoice.pdf")
        .build();
    if (!msg) {
        std::cerr << msg.error().message << '\n';
        co_return;
    }

    mailxx::smtp::session session(io.get_executor(), {
        .host = "smtp.example.com",
        .port = 587,
        .security = mailxx::net::tls_mode::starttls,
        .username = "alice@example.com",
        .password = std::move(password)
    });
    auto report = co_await session.send(*msg);
    if (!report && report.error)
        std::cerr << report.error->message << '\n';
    (void)co_await session.quit();
}
```

`message_builder` accepts bare addresses or a display name followed by an address. It combines plain text and HTML in `multipart/alternative` inside `multipart/mixed` when files are present. Pass an explicit MIME type to `attach` for files other than PDF or generic binary data.

`smtp::session` connects on first use and serializes calls. It requires TLS for authentication, keeps its credentials until destruction and never resends automatically. Set `method` to `auth_method::xoauth2` and supply an access token in `password` for XOAUTH2. Use `smtp::client` for explicit protocol control.

### Send an Email

mailxx exposes a coroutine-only async API for performance and simplicity. A single code path means fewer executor edge
cases, no callback/future wrappers, and consistent error handling via `result<T>`.

If you need to drive it from callback-based code, you can bridge with `co_spawn` and invoke your handler when the
coroutine completes (example below). You can also pass any Asio completion token to
`co_spawn(io, task, token)`. The raw handler can surface `std::exception_ptr` if your coroutine throws
unexpectedly, but mailxx reports library errors via `result<T>`, so the pattern below keeps `error_info` at the
boundary.

#### Coroutines (C++23)

```cpp
#include <mailxx/mailxx.hpp>

mailxx::asio::awaitable<void> send_email(mailxx::smtp::client& smtp)
{
    if (auto res = co_await smtp.connect("smtp.gmail.com", 587); !res) co_return;
    if (auto res = co_await smtp.read_greeting(); !res) co_return;
    if (auto res = co_await smtp.ehlo(); !res) co_return;

    mailxx::asio::ssl::context tls_ctx(mailxx::asio::ssl::context::tls_client);
    if (auto res = co_await smtp.start_tls(tls_ctx); !res) co_return;
    if (auto res = co_await smtp.ehlo(); !res) co_return;

    if (auto res = co_await smtp.authenticate("user@gmail.com", "app-password",
                                              mailxx::smtp::auth_method::login); !res) co_return;

    mailxx::message msg;
    msg.from({"Sender Name", "sender@gmail.com"});
    msg.add_recipient({"Recipient", "recipient@example.com"});
    msg.subject("Hello from mailxx!");
    msg.content("This is a test email sent with mailxx.");

    if (auto res = co_await smtp.send(msg); !res) co_return;
    if (auto res = co_await smtp.quit(); !res) co_return;
}

int main()
{
    mailxx::asio::io_context io;
    mailxx::smtp::client smtp(io);

    mailxx::asio::co_spawn(io, send_email(smtp), mailxx::asio::detached);
    io.run();
}
```

#### Bridge with co_spawn (callbacks or futures)

```cpp
#include <mailxx/mailxx.hpp>

mailxx::asio::io_context io;
mailxx::smtp::client smtp(io);

auto on_done = [](const mailxx::error_info& err) {
    if (err.code != mailxx::errc::ok)
        std::cerr << "SMTP failed: " << err.message << "\n";
};

mailxx::asio::co_spawn(io,
    [&]() -> mailxx::asio::awaitable<void> {
        if (auto res = co_await smtp.connect("smtp.gmail.com", 587); !res) { on_done(res.error()); co_return; }
        if (auto res = co_await smtp.read_greeting(); !res) { on_done(res.error()); co_return; }
        if (auto res = co_await smtp.ehlo(); !res) { on_done(res.error()); co_return; }
        on_done({});
    },
    mailxx::asio::detached);

io.run();
```

To return a `std::future`, use `mailxx::asio::co_spawn(io, task, mailxx::asio::use_future)`.

### Receive Emails (IMAP)

#### Coroutines (C++23)

```cpp
#include <mailxx/mailxx.hpp>

mailxx::asio::awaitable<void> fetch_emails(mailxx::imap::client& imap)
{
    mailxx::asio::ssl::context tls_ctx(mailxx::asio::ssl::context::tls_client);
    if (auto res = co_await imap.connect("imap.gmail.com", 993, mailxx::net::tls_mode::implicit, &tls_ctx); !res)
        co_return;
    if (auto res = co_await imap.read_greeting(); !res) co_return;
    if (auto res = co_await imap.login("user@gmail.com", "app-password"); !res) co_return;

    if (auto sel = co_await imap.select("INBOX"); !sel) co_return;
    auto uids = co_await imap.uid_search("ALL");
    if (!uids || uids->empty()) co_return;

    auto msg = co_await imap.uid_fetch_rfc822(uids->front());
    if (msg)
        std::cout << "Subject: " << msg->subject() << "\n";

    (void)co_await imap.logout();
}
```

### Synchronize a mailbox

```cpp
mailxx::imap::mailbox_checkpoint saved;
auto first = co_await imap.synchronize("INBOX", saved);
if (!first) co_return;
saved = std::move(first->checkpoint);

auto changes = co_await imap.synchronize("INBOX", saved);
if (!changes) co_return;
if (changes->reset)
    std::cout << "Discard cached UIDs for this mailbox.\n";
for (auto uid : changes->added)
    std::cout << "New UID " << uid << '\n';
for (auto uid : changes->removed)
    std::cout << "Removed UID " << uid << '\n';
for (auto uid : changes->flags_changed)
    std::cout << "Flags changed for UID " << uid << '\n';
saved = std::move(changes->checkpoint);
```

Keep a checkpoint per account and mailbox. Apply changes and save the new checkpoint together. A mailbox change or a new UIDVALIDITY sets `reset` and lists every current UID in `added`. A failed sync leaves the caller's checkpoint intact.

`synchronize` selects the mailbox read-only with EXAMINE. It fetches UIDs and flags without downloading bodies. After `capability()` and successful `enable_qresync()`, it can resume from a saved HIGHESTMODSEQ. If the updates cannot account for the message count, it fetches all UIDs and flags again. `options::max_search_results` limits the mailbox size, with a default of 10,000. The flag lists in `checkpoint.flags_by_uid` use uppercase ASCII for comparisons.

### IMAP IDLE (Push Notifications)

```cpp
auto idle_res = co_await imap.idle_start();
if (!idle_res)
    co_return;
auto idle = std::move(*idle_res);

auto event = co_await idle.idle_read_event();
if (event && event->kind == mailxx::imap::idle_event_kind::exists)
    std::cout << "EXISTS " << event->number << "\n";

(void)co_await idle.idle_stop();
```

`idle_read()` still returns the raw server line. `idle_read_event()` classifies `EXISTS`, `EXPUNGE`, and `FETCH`.

### Connection Pooling

```cpp
#include <mailxx/pool/smtp_pool.hpp>

mailxx::pool::pool_config config{
    .min_connections = 2,
    .max_connections = 10,
    .idle_timeout = std::chrono::minutes(5),
    .acquire_timeout = std::chrono::seconds(30)
};

mailxx::asio::ssl::context tls_ctx(mailxx::asio::ssl::context::tls_client);
mailxx::pool::smtp_pool pool(io.get_executor(), config);
auto configured = pool.configure("smtp.example.com", "587", tls_ctx,
               mailxx::pool::pool_credentials{"user", "pass"},
               mailxx::smtp::auth_method::login);
if (!configured) co_return;

mailxx::message message;
// ... setup message ...

auto reply = co_await pool.send(message);
if (reply) std::cout << reply->status << '\n';
```

### Rate Limiting

```cpp
#include <mailxx/pool/rate_limiter.hpp>

// 100 emails per hour
mailxx::rate_limiter limiter(io.get_executor(), mailxx::rate_limit_config::per_hour(100));

for (const auto& msg : messages) {
    co_await limiter.acquire();  // Wait if rate limit exceeded
    (void)co_await smtp.send(msg);
}

// Non-blocking check
if (limiter.try_acquire()) {
    (void)co_await smtp.send(msg);
} else {
    std::cout << "Rate limit exceeded, retry in "
              << std::chrono::duration_cast<std::chrono::milliseconds>(limiter.time_until_available()).count() << "ms\n";
}
```

### Delivery Status Notification (DSN)

```cpp
mailxx::smtp::dsn_options dsn{
    .ret = mailxx::smtp::dsn_ret::hdrs,
    .notify = mailxx::smtp::dsn_notify::success | mailxx::smtp::dsn_notify::failure,
    .envid = "unique-envelope-id"
};

mailxx::smtp::envelope_dsn env({}, dsn);
auto reply = co_await smtp.send(msg, env);
```

### SMTP submission outcomes

```cpp
mailxx::smtp::submission_options opts;
opts.pipelining = true;    // Used if the server advertises PIPELINING.
opts.allow_partial = true; // Explicitly allow delivery to a subset of recipients.
auto report = co_await smtp.submit(msg, {}, opts);
for (const auto& recipient : report.recipients)
    std::cout << recipient.address << " " << recipient.server.status << '\n';
if (report.state == mailxx::smtp::submission_state::unknown)
    std::cerr << "Check the server before resending this message.\n";
```

| State | Meaning |
| --- | --- |
| `accepted` | A final 2xx reply confirmed server acceptance. Delivery can still fail later. `queued` remains an alias. `queue_id` is empty unless the reply includes a recognized identifier. |
| `rejected` | The server explicitly refused a command. Inspect `server` and the per-recipient replies. |
| `not_submitted` | The operation stopped before the server could accept the body. A recipient status of zero means no reply was recorded. |
| `unknown` | A final DATA terminator or BDAT LAST payload may have arrived without a definitive reply. Blind retries can duplicate delivery. |

`send` still returns `result<reply>` and reports uncertainty as `errc::smtp_submission_unknown`. `submit` requires all recipients by default. `send_frozen` preserves serialized MIME bytes and uses BDAT when CHUNKING is available. DSN stays on the envelope.

`send_with_reconnection` and `submit_with_reconnection` only retry eligible connection failures before the final transfer when a policy is enabled. Supply credentials for authenticated reconnects and the original TLS context for TLS reconnects. A missing acknowledgement suppresses automatic retries. `timeout_config::connect` controls the TCP connection deadline across resolved endpoints.

### File attachments

SMTP submission and IMAP APPEND format headers and text in memory. They read file-backed attachments in 16 KiB blocks with Asio and await each network write before requesting another block. A metadata executor handles opening files and querying their size. Keep the message and its files unchanged until completion. Platforms without Asio file support return `errc::file_io_unavailable` for file sources. In-memory attachments still work. The synchronous `message::format` API remains available for offline use.

## Real-World Validation CLI

The repository ships a `CLI11`-based validation executable under `tools/` for protocol-level testing against real servers.

### Build

```bash
cmake -S . -B build \
  -Dmailxx_BUILD_REALWORLD_CLI=ON \
  -Dmailxx_BUILD_TESTS=ON

cmake --build build --target mailxx_realworld_cli
```

### Examples

```bash
# SMTP relay / port 25
build/tools/mailxx_realworld_cli smtp \
  --host localhost --port 25 --tls-mode none \
  --from test.fse@caveo.fr --to test.fse@caveo.fr

# Submission / port 587 with STARTTLS + AUTH
build/tools/mailxx_realworld_cli smtp \
  --host localhost --port 587 --tls-mode starttls --insecure \
  --username test.fse@caveo.fr --secret "$MAILXX_LAB_SECRET" --auth-method plain \
  --from test.fse@caveo.fr --to test.fse@caveo.fr

# IMAP
build/tools/mailxx_realworld_cli imap \
  --host localhost --port 143 --tls-mode none \
  --username test.fse@caveo.fr --secret "$MAILXX_LAB_SECRET" \
  --auth-method login --allow-cleartext-auth \
  --mailbox INBOX --search ALL

# POP3 / APOP
build/tools/mailxx_realworld_cli pop3 \
  --host localhost --port 110 --tls-mode none \
  --username test.fse@caveo.fr --secret "$MAILXX_LAB_SECRET" \
  --auth-method apop --message-no 1 --top-lines 20
```

`MAILXX_LAB_SECRET` is the password of that account on the server under test. The literal `secret` is not accepted by the local Dovecot used for the lab.

Validated real-world paths:
- SMTP on port `25`
- SMTP submission on port `587` with `STARTTLS + AUTH`
- POP3 on port `110` with `LOGIN` and `APOP`
- IMAP on port `143`

## Low-Level Dialog API

`mailxx::net::dialog` now exposes explicit write contracts only:

```cpp
co_await dlg.write_line_view_r("NOOP");

std::string_view chunk = payload;
co_await dlg.write_raw_view_r(chunk);

co_await dlg.write_raw_r(std::move(payload));
co_await dlg.write_raw_buffer_r(chunk, std::move(owner));
```

Notes:
- `write_line_view*` takes a logical line and appends `CRLF` on the wire.
- `write_line_buffer*` is for advanced cases where the view and the owner are distinct.
- `write_raw*` never performs implicit ownership selection.

## Breaking Changes

The connection pool and rate limiter now return a configuration snapshot by value from `config()`. Call `config()` again to see later changes. The pool enforces its maximum while connections are being created, wakes waiters on invalidation and reports a failed factory's error after the configured retries.

SMTP callers that retry failed sends should handle `smtp_submission_unknown` separately. `send_frozen` accepts a final 2xx reply even when the server omits its queue identifier. Check `queue_id.empty()` separately when an identifier is required.

The following deprecated or ambiguous APIs were removed:

- `mime::header_codec()`
- `mime::line_policy(encoder, decoder)`
- `codec::line_len_policy_t::VERYLARGE`
- `dialog::write_line(std::string&&)` public entry point

Migration summary:
- use explicit `string_t` codecs on values instead of a mutable header codec policy
- use `line_policy(codec::line_len_policy_t)` only
- use `write_line_view*`, `write_line_buffer*`, `write_raw*`, `write_raw_view*`, `write_raw_buffer*`

## Project Structure
```
mailxx/
├── include/mailxx/
│   ├── mailxx.hpp          # Main header (includes all)
│   ├── codec/              # Base64, Quoted-Printable, etc.
│   ├── mime/               # MIME message handling
│   ├── smtp/               # SMTP client
│   ├── imap/               # IMAP client  
│   ├── pop3/               # POP3 client
│   ├── pool/               # Connection pooling & rate limiting
│   ├── net/                # Network abstractions
│   └── detail/             # Internal implementation
├── examples/               # Usage examples
├── test/                   # Unit tests
└── modules/                # C++20 modules (experimental)
```

## 🔧 CMake Integration

```cmake
# Option 1: FetchContent
include(FetchContent)
FetchContent_Declare(
    mailxx
    GIT_REPOSITORY https://github.com/sguinebert/mailxx.git
    GIT_TAG main
)
FetchContent_MakeAvailable(mailxx)

target_link_libraries(your_target PRIVATE mailxx::mailxx)

# Option 2: find_package (after installation)
find_package(mailxx REQUIRED)
target_link_libraries(your_target PRIVATE mailxx::mailxx)
```

## 📦 C++20 Modules (Experimental)

mailxx provides experimental C++20 module support for faster compilation and better encapsulation:

```
modules/
├── mailxx.cppm          # Primary module interface
├── mailxx.codec.cppm    # Base64, Quoted-Printable, etc.
├── mailxx.mime.cppm     # MIME message handling
├── mailxx.smtp.cppm     # SMTP client
├── mailxx.imap.cppm     # IMAP client
├── mailxx.pop3.cppm     # POP3 client
└── mailxx.net.cppm      # Network abstractions
```

### Usage with Modules

```cpp
import mailxx;           // Import everything
// or selectively:
import mailxx.smtp;      // Only SMTP
import mailxx.mime;      // Only MIME

int main() {
    mailxx::smtp::client smtp(io);
    // ...
}
```

### CMake with Modules

```cmake
# Requires CMake 3.28+ and a compatible compiler
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_SCAN_FOR_MODULES ON)

add_executable(my_app main.cpp)
target_sources(my_app
    PUBLIC FILE_SET CXX_MODULES FILES
        ${mailxx_SOURCE_DIR}/modules/mailxx.cppm
        ${mailxx_SOURCE_DIR}/modules/mailxx.smtp.cppm
        # ... other modules as needed
)
```

### Compiler Support

| Compiler | Module Support | Notes |
|----------|----------------|-------|
| **MSVC 2022** | ✅ Full | Best support currently |
| **GCC 14+** | ✅ Good | Requires `-fmodules-ts` |
| **Clang 17+** | ⚠️ Partial | Improving rapidly |

> **Note**: C++20 modules are still evolving. For production use, the traditional header-only approach is recommended until module tooling matures.

## 🔐 Security Notes

- **Never hardcode passwords** - Use environment variables or secure vaults
- **Use App Passwords** for Gmail/Outlook when 2FA is enabled
- **Prefer TLS/SSL** connections (port 465/993/995 or STARTTLS on 587/143/110)
- **Pool return** calls `clear_secrets()`. POP3 wipes the username and secret it kept for reconnect. The low-level SMTP and IMAP clients release the secret after authentication. `send_with_reconnection` receives credentials from the caller. The high-level `smtp::session` retains its own secret for future connections and clears that copy on destruction.

## ✅ Parsing & Strictness (Real-World Friendly by Default)

mailxx defaults to **lenient parsing** to handle real‑world emails that are often not perfectly RFC‑compliant. This means the library tolerates common deviations (empty header values, unknown encodings, extra whitespace in parameters, etc.) and applies sensible fallbacks instead of failing.

If you want strict RFC enforcement (validation, testing, or strict servers), enable strict modes explicitly:

```cpp
mailxx::message msg;
msg.strict_mode(true);        // strict header parsing / validation
msg.strict_codec_mode(true);  // strict codec validation (e.g., 7bit)
```

**What changes in strict mode:**
- **Header parsing**: empty/invalid headers become errors instead of being defaulted.
- **Unknown values**: unknown Content‑Transfer‑Encoding or Content‑Disposition cause failures.
- **Parameter parsing**: extra whitespace/backslashes tolerated in lenient mode are rejected.
- **Codec validation**: strict 7bit rejects non‑ASCII bytes.

**Note on strict codec coverage:** `strict_codec_mode(true)` makes 7bit reject NUL and every octet above 127. 8bit rejects NUL in both modes and still accepts octets 128–255. Base64 strict mode rejects a line longer than the configured policy. Quoted-printable does not add a further strict failure.

## 📋 Supported RFCs

| RFC | Description |
|-----|-------------|
| [RFC 5321](https://tools.ietf.org/html/rfc5321) | SMTP Protocol |
| [RFC 5322](https://tools.ietf.org/html/rfc5322) | Internet Message Format |
| [RFC 3501](https://tools.ietf.org/html/rfc3501) | IMAP4rev1 |
| [RFC 1939](https://tools.ietf.org/html/rfc1939) | POP3 Protocol |
| [RFC 2045-2049](https://tools.ietf.org/html/rfc2045) | MIME |
| [RFC 2177](https://tools.ietf.org/html/rfc2177) | IMAP IDLE |
| [RFC 2087](https://tools.ietf.org/html/rfc2087) | IMAP QUOTA (`GETQUOTAROOT` when advertised) |
| [RFC 2342](https://tools.ietf.org/html/rfc2342) | IMAP NAMESPACE (when advertised) |
| [RFC 5256](https://tools.ietf.org/html/rfc5256) | IMAP SORT and THREAD (when that algorithm is advertised) |
| [RFC 6851](https://tools.ietf.org/html/rfc6851) | IMAP MOVE (when advertised) |
| [RFC 7162](https://tools.ietf.org/html/rfc7162) | IMAP CONDSTORE and QRESYNC (one `HIGHESTMODSEQ`, `VANISHED` ranges stored) |
| [RFC 4315](https://tools.ietf.org/html/rfc4315) | IMAP UIDPLUS (`UID EXPUNGE` when advertised) |
| [RFC 3691](https://tools.ietf.org/html/rfc3691) | IMAP UNSELECT (when advertised) |
| [RFC 4978](https://tools.ietf.org/html/rfc4978) | IMAP COMPRESS=DEFLATE (when advertised and zlib is linked) |
| [RFC 5161](https://tools.ietf.org/html/rfc5161) | IMAP ENABLE |
| [RFC 6855](https://tools.ietf.org/html/rfc6855) | IMAP UTF8=ACCEPT (when advertised) |
| [RFC 3030](https://tools.ietf.org/html/rfc3030) | SMTP CHUNKING (`BDAT` on `send_frozen`) |
| [RFC 2920](https://tools.ietf.org/html/rfc2920) | SMTP PIPELINING (formatting `send` path) |
| [RFC 1870](https://tools.ietf.org/html/rfc1870) | SMTP SIZE |
| [RFC 6152](https://tools.ietf.org/html/rfc6152) | SMTP 8BITMIME |
| [RFC 6531](https://tools.ietf.org/html/rfc6531) | SMTP SMTPUTF8 |
| [RFC 3461](https://tools.ietf.org/html/rfc3461) | SMTP DSN |

## 📄 License

MIT License - Copyright (c) 2025 Sylvain Guinebert

## 🙏 Acknowledgments

This project was originally inspired by [mailio](https://github.com/karastojko/mailio) by Tomislav Karastojković. 
mailxx has since evolved into a completely redesigned modern C++23 library with async/coroutine support, 
header-only architecture, and extensive new features.

## 📬 Contact

- **Issues**: [GitHub Issues](https://github.com/sguinebert/mailxx/issues)
- **Author**: Sylvain Guinebert





