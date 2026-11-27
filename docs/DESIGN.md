# Design notes

## Layers

| Layer | File | Responsibility |
|---|---|---|
| Transport | `isotp.c` | one CAN id pair: segmentation, reassembly, flow control, timing |
| Node | `uds_node.c` | physical link + functional single frames, one request at a time, reset after the response |
| Application | `uds_server.c` | sessions, security, service dispatch and handlers; transport independent |
| Crypto / checks | `uds_key.c`, `sha256.c`, `crc32.c` | key derivation (HMAC-SHA256), image CRC |
| Platform | callbacks in `uds_platform_t` | flash erase / write / read, random numbers |

The server never sees CAN frames and the transport never interprets UDS bytes, so each part is
tested on its own (`test_isotp`, `test_uds`) and together (`test_e2e`).

## Execution model

- Everything is polled: `uds_node_on_can_frame()` from the CAN receive path,
  `uds_node_poll()` every millisecond. Time is a `uint32_t` millisecond counter supplied by the
  caller; all comparisons use `(uint32_t)(now - since)`, so the 49-day wrap is harmless.
- No dynamic memory. Buffers live in `uds_node_t` (512-byte request and response).
- Not re-entrant: frame input and poll must run in the same context, or the caller serialises
  them (e.g. the receive interrupt queues frames for the task that polls).
- A received ISO-TP message stays in the receive buffer until the server has handled it and the
  response is on its way; a new first frame in that time is answered with flow status OVERFLOW,
  a new single frame is ignored. This gives back-pressure without a second buffer.

## ISO-TP decisions

- STmin 0xF1–0xF9 (100–900 µs) is rounded up to the 1 ms tick; reserved values are treated as
  127 ms, as ISO 15765-2 requires.
- STmin is enforced between consecutive frames of a block; after a flow control frame the next
  consecutive frame may go out immediately.
- A single frame during a reception aborts it (`UNEXP_PDU`) and is delivered; a first frame
  restarts the reception.
- Frames with DLC < 8 are accepted when the payload fits (some testers do not pad); the node
  always sends 8 bytes padded with 0xCC.
- The 4-bit sequence number cannot reveal the loss of exactly 16 consecutive frames. The
  download is therefore protected end-to-end by the CRC check routine; the ISO-TP fuzz target
  knows this case and only checks the payload when fewer than 16 consecutive frames were lost.

## UDS decisions

**Check order.** Service supported → supported in this session → minimum length → handler. Inside
the handler: length → sub-function → conditions → sequence → range → security, following the
NRC handling of ISO 14229-1. Range is checked before security so a tester gets a clear 0x31 for
a wrong address even when locked.

**Sessions.** Programming is only reachable from extended. Every session change and the S3 timeout
(5 s without a request) lock security and abort an active download.

**Security access.**
- The seed is 16 bytes from the platform RNG; if the RNG fails the server answers 0x22 rather than
  using a weak seed.
- key = first 16 bytes of HMAC-SHA256(secret, seed ‖ level). Recorded seed/key pairs do not help
  an attacker, unlike the XOR / shift algorithms common in older ECUs.
- Each seed allows exactly one key attempt. After `max_attempts` wrong keys the server answers
  0x36 and then 0x37 until the delay has passed; the same delay runs after start-up, so resetting
  the ECU does not give fresh attempts.
- The key is compared in constant time; the expected key is wiped from the stack.
- When already unlocked the seed is all zeros, as the standard specifies.

**Download.**
- An erase (routine 0xFF00) is required before every download and is consumed by
  RequestDownload: flash is never programmed twice without an erase.
- TransferData accepts the expected block counter, or a repeat of the last one. A repeat means the
  tester did not get the response; it is acknowledged **without writing again**, which makes the
  retry safe on real flash. Any other counter gives 0x73.
- A write error aborts the download (0x72); the tester has to erase again, because the block may
  be half written.
- RequestTransferExit only succeeds when exactly the announced number of bytes arrived. The check
  routine then compares the CRC-32 of the programmed range with the value from the tester.

**Functional requests** (0x7DF) are single frames only. Negative responses 0x11, 0x12, 0x31,
0x7E and 0x7F are not sent to them, so a broadcast does not produce a flood of NRCs from ECUs
that do not support the service.

## Verification

| Level | How |
|---|---|
| Unit | `test_isotp`, `test_uds`, `test_crypto` against hand-built frames and requests |
| Integration | `test_e2e`: tester and ECU on a simulated bus with targeted and random frame loss |
| Property | fuzz targets with invariants: well-formed responses, no secured effect while locked, no double programming, transport indices in range, delivered message identical to the sent one |
| Cross-implementation | `key_python`: C key derivation equals Python `hmac` |
| Tooling | gcc and clang with ASan / UBSan, libFuzzer in CI, cppcheck, `-Werror` with conversion warnings |
| Test quality | mutation check, see the README |

The simulated flash enforces the real constraint that a byte can be programmed once per erase;
a violation is counted and checked by the tests and the fuzz invariants.
