# TODO Roadmap

This document groups the current `TODO` / `FIXME` markers found in `include/` and `test/` into implementation work items.

The `Files to touch` column lists the most likely entry points, not necessarily an exhaustive patch set.

## Legend

- Priority
  - `P0`: bug already visible in tests or formatting output
  - `P1`: correctness or RFC compliance gap
  - `P2`: maintainability or API cleanup
  - `P3`: design exploration or larger refactor
- Effort
  - `S`: small change
  - `M`: medium-sized change
  - `L`: multi-file or behavior-changing refactor
- Risk
  - `Low`: local behavior, narrow blast radius
  - `Medium`: formatting/parsing changes with protocol impact
  - `High`: public API, data model, or wire-format behavior changes

## Status

Items 1 to 14 and 16 are done. The library stays header-only. A MIME body stays a `std::string`, which already carries a NUL. `send(const message&)`, `uid_fetch_rfc822`, and `dialog::read_line` stay as they are.

- Items 1 to 7: frozen formatting, stable parse, and the strict codec checks covered by `test_message`, `test_message_stable`, and `test_codec_headers`.
- Items 8, 9, 10, 12, 13, 14, and 16: RFC 2231 continuations, the real Q-codec budget, Q separated from quoted-printable, US-ASCII as the default charset, strict 7bit/8bit, and reserved headers.
- Item 11: `mime::parse(std::string_view)` walks the caller buffer. A line is copied only when it is kept. `format_content` reserves one string for quoted-printable, 7bit, 8bit, and binary. Q and percent still return one string per folded line, because a continuation is a separate header parameter. No translation unit was extracted. A clean compile of `test_message` takes about 14 seconds.
- Dialogue: `send_frozen` accepts DSN on `MAIL FROM` and `RCPT TO` only, and uses `BDAT` when `CHUNKING` was announced. One `UID FETCH` asks for flags and a bounded `BODY.PEEK`. `IDLE` events are `EXISTS`, `EXPUNGE`, and `FETCH`. `UID MOVE` is refused unless `MOVE` was announced.
- Extensions, each only after the matching capability: `ENABLE CONDSTORE`, `ENABLE QRESYNC` with one `HIGHESTMODSEQ` token, `COMPRESS DEFLATE` under the dialogue with the literal size as the decompressed ceiling, and `ENABLE UTF8=ACCEPT`. SMTP international addresses already use `SMTPUTF8` when that capability was announced.
- The local Postfix accepts frozen `BDAT` and DSN submissions and returns `2.0.0 Ok: N bytes queued as <id>`. The local Dovecot advertises `CONDSTORE`, `QRESYNC`, and `MOVE`: the proof enables the first two, reads flags with a bounded `BODY.PEEK`, sees `IDLE EXISTS`, and `UID MOVE`s the message. `COMPRESS=DEFLATE` and `UTF8=ACCEPT` are not announced, so those commands are not sent.

## Decisions

15. The body, the attachment filename, and the display name stay in the current types. A `std::string` already stores a NUL, and splitting storage would change every format and parse caller.

17. `mixed` stays a multipart subtype, not a top-level media type. `7bit` is a content-transfer-encoding; US-ASCII is a charset. `content_disposition_t` stays an enumeration, and filename parameters stay on the attribute map.

18. The codec base stays a holder for the line policy. `encode` and `decode` are not a virtual interface: Base64, quoted-printable, Q, percent, and binary do not share one return type, and a virtual call would not remove a copy.

## Closed inventory

Items 1 to 14 and 16 are done. Items 15, 17, and 18 are the decisions above. The old line-numbered work table described those items as if they were still open; that table is retired.

Typed IMAP commands now cover `CREATE`, `DELETE`, `RENAME`, `EXPUNGE`, `UID COPY`, `NAMESPACE`, `GETQUOTAROOT`, `UID SORT`, and `UID THREAD`. Each extension command is refused unless the server advertised it. The parsers live in `imap/types.hpp` and are covered by `test_imap_parse`.

`STATUS`, `SUBSCRIBE`, `UNSUBSCRIBE`, `LSUB`, `UID EXPUNGE`, `UNSELECT`, and `UID FETCH` with `CHANGEDSINCE` are typed as well. `UID EXPUNGE` requires `UIDPLUS`, `UNSELECT` requires `UNSELECT`, and `CHANGEDSINCE` requires `CONDSTORE`. After `ENABLE UTF8=ACCEPT`, mailbox names are sent as UTF-8; otherwise they stay modified UTF-7. `LIST` attributes can be mapped with `role_from_attributes`. `ENVELOPE` and `BODYSTRUCTURE` accept `{n}` strings when the matching literal octets are supplied.

## Reliability and usability

- SMTP submission now records per-recipient replies and the final outcome. A missing acknowledgement after DATA or BDAT LAST prevents automatic replay.
- SMTP and IMAP APPEND share an asynchronous attachment renderer. File contents use Asio random-access reads. Only opening a file and querying its size use the metadata executor.
- `message_builder` and `smtp::session` cover common UTF-8 mail, HTML alternatives, file attachments and authenticated connection reuse.
- `imap::client::synchronize` compares mailbox-scoped UID and flag checkpoints. It uses QRESYNC when enabled and falls back to a complete metadata fetch if needed.
- The package exports its dependencies. The installed-package consumer in `test/consumer` compiles the README examples.
- Pool capacity includes in-flight connection creation. Invalidation and failed creation wake a waiting caller, and draining clears the idle counts.

## Still open

- `COMPRESS=DEFLATE` and `UTF8=ACCEPT` are implemented and skipped when the server does not advertise them. The local Dovecot does not advertise them, so they have no live proof.
- Large-mailbox synchronization still needs a paged API. The current snapshot is bounded by `max_search_results`.
- A clean compile of `test_message` takes about 14 seconds. The library stays header-only.
- Validate the new flows against live providers and add memory benchmarks for large attachments.
