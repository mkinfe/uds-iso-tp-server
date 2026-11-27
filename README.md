# UDS Diagnostic Server over ISO-TP (CAN)

![CI](https://github.com/mkinfe/uds-iso-tp-server/actions/workflows/ci.yml/badge.svg)

An ECU-side diagnostic stack in C11: the **ISO 15765-2 (ISO-TP)** transport over classic CAN and
a **UDS (ISO 14229-1)** server with sessions, HMAC-based security access, data identifiers and a
complete **flash download sequence** — the protocol a workshop tester or an end-of-line station
uses to read data from an ECU and to reprogram it.

No dynamic memory, no threads, no OS: the application feeds CAN frames in and calls a poll
function every millisecond. Tested on a simulated CAN bus with frame loss, fuzzed with libFuzzer,
and runnable on Linux SocketCAN.

## Features

**ISO-TP (ISO 15765-2)**
- Single, first, consecutive and flow control frames, messages up to 4095 bytes
- Block size and STmin in both directions (including the 100–900 µs values and the reserved-value rule)
- Wait frames with a limit, N_Bs / N_Cr timeouts, wrong sequence number and overflow detection
- Frame padding, normal addressing, physical and functional (broadcast) requests

**UDS (ISO 14229-1)**

| Service | | Notes |
|---|---|---|
| 0x10 | DiagnosticSessionControl | default / programming / extended; programming only from extended |
| 0x11 | ECUReset | hard and soft reset, executed after the response has been sent |
| 0x22 | ReadDataByIdentifier | up to 8 identifiers per request |
| 0x27 | SecurityAccess | 16-byte random seed, HMAC-SHA256 key, attempt counter and lockout delay |
| 0x2E | WriteDataByIdentifier | per-identifier access rights, optionally only when unlocked |
| 0x31 | RoutineControl | 0xFF00 erase memory, 0x0202 check memory (CRC-32) |
| 0x34 / 0x36 / 0x37 | RequestDownload / TransferData / RequestTransferExit | block counter with wrap-around, safe retry of a block |
| 0x3E | TesterPresent | keeps a non-default session alive (S3 timer) |

- ISO 14229-1 negative response codes in the standard check order, session table per service
- suppressPosRspMsgIndicationBit, and the NRCs that must not be sent to functional requests
- Strict warnings (`-Wconversion -Wsign-conversion -Werror`), CI with gcc / clang,
  AddressSanitizer / UBSan, libFuzzer and cppcheck

## How it works

```mermaid
flowchart LR
    CAN["CAN driver"] -- "frames 0x7E0 (physical)" --> TP["ISO-TP link<br/>segmentation, flow control,<br/>timeouts"]
    CAN -- "frames 0x7DF (functional)" --> FN["single-frame<br/>functional request"]
    TP -- "complete request" --> SRV["UDS server<br/>session, security,<br/>service handlers"]
    FN --> SRV
    SRV -- "response" --> TP
    TP -- "frames 0x7E8" --> CAN
    SRV --> PLAT["platform callbacks<br/>erase / write / read flash,<br/>random"]
```

A typical reprogramming sequence, as the end-to-end test runs it:

```mermaid
sequenceDiagram
    participant T as Tester
    participant E as ECU
    T->>E: 10 03 extended session
    T->>E: 10 02 programming session
    T->>E: 27 01 request seed
    E-->>T: 67 01 + 16-byte seed
    T->>E: 27 02 + key = HMAC-SHA256(secret, seed ‖ level)[0..15]
    T->>E: 31 01 FF00 addr size (erase)
    T->>E: 34 00 44 addr size (request download)
    E-->>T: 74 20 0102 (max. 258 bytes per block)
    loop each block of 256 bytes
        T->>E: 36 bsc data
        E-->>T: 76 bsc
    end
    T->>E: 37 (transfer exit)
    T->>E: 31 01 0202 crc32 (check memory)
    E-->>T: 71 01 0202 00 (CRC matches)
    T->>E: 11 01 (reset)
```

## Security and robustness

| Threat / fault | Defence | Test |
|---|---|---|
| Key derived from recorded seed/key pairs (XOR or shift algorithms) | key = HMAC-SHA256 with a secret, seed from a cryptographic RNG | `test_security_access`, `test_hmac_rfc4231` |
| Brute force of the key | one attempt per seed, lockout delay after 3 wrong keys, delay also after reset | `test_security_access`, `test_program_image` |
| Timing side channel on the key compare | constant-time compare | design |
| Flashing or writing protected data without unlocking | security check in every secured service; session change and S3 timeout lock again | `test_routine_control`, `test_write_data_by_identifier`, `test_s3_timeout`, fuzz invariant |
| Writing outside the flash window, address overflow | overflow-safe range checks | `test_routine_control`, `test_download_sequence` |
| Lost TransferData response → tester repeats the block | repeated block acknowledged **without programming flash twice** | `test_lost_response`, `test_download_sequence`, fuzz invariant |
| Lost / corrupted CAN frames | sequence numbers, timeouts, tester retry | `test_lost_consecutive_frame`, `test_lost_flow_control`, `test_random_frame_loss` |
| Malformed requests and frames | length checks before every access | fuzzing (libFuzzer and seeded random inputs under sanitizers) |

## Usage

```c
uds_node_config_t cfg;
static uds_node_t node;

uds_node_default_config(&cfg);              /* 0x7E0 / 0x7DF -> 0x7E8, ISO-TP defaults */
cfg.send = can_send;                        /* your CAN driver */
cfg.uds.platform = (uds_platform_t){ flash_erase, flash_write, flash_read, trng_read, NULL };
cfg.uds.dids = dids;  cfg.uds.did_count = n_dids;
cfg.uds.mem_start = 0x00010000u;  cfg.uds.mem_size = 0x10000u;
cfg.uds.secret = secret;  cfg.uds.secret_len = 32u;
cfg.uds.max_attempts = 3u;  cfg.uds.security_delay_ms = 10000u;  cfg.uds.s3_timeout_ms = 5000u;
uds_node_init(&node, &cfg, now_ms());

/* CAN receive interrupt or task */
uds_node_on_can_frame(&node, id, data, dlc, now_ms());
/* every millisecond */
uds_node_poll(&node, now_ms());
if (uds_node_take_reset(&node) != 0u) { NVIC_SystemReset(); }
```

Tester side, compute a key for a seed: `./build/uds_keycalc <secret-hex> <seed-hex>`.

Linux with a virtual CAN interface ([`examples/socketcan`](examples/socketcan/uds_ecu_socketcan.c)):

```sh
sudo modprobe vcan && sudo ip link add dev vcan0 type vcan && sudo ip link set up vcan0
./build/uds_ecu_socketcan vcan0
# other shell, can-utils (kernel ISO-TP module):
isotprecv -s 7E0 -d 7E8 vcan0 &
echo "22 F1 90" | isotpsend -s 7E0 -d 7E8 -p CC vcan0   # prints 62 F1 90 + VIN
```

## Build and test

```sh
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build --output-on-failure
```

| Test | What it covers |
|---|---|
| `isotp` | 13 tests: frame layout and padding, 4095-byte message, BS / STmin timing, STmin encodings, overflow, wait frames, invalid flow status, N_Bs / N_Cr timeouts, wrong sequence number, interrupted reception, ignored frames, send failures |
| `uds` | 13 tests: every service, NRC order, functional addressing, security access incl. lockout, S3 timeout, erase / download / transfer / exit / CRC check, block counter wrap, write failure |
| `e2e` | tester and ECU on a simulated CAN bus: 3000-byte image programmed and verified, reset, functional TesterPresent, lost consecutive frame / flow control / response, 20 runs with random frame loss |
| `crypto` | SHA-256, HMAC-SHA256 (RFC 4231 cases 1, 2, 6), CRC-32 check value, key derivation |
| `fuzz_uds`, `fuzz_isotp` | the libFuzzer targets with 20,000 seeded random and mutated inputs each; invariants abort on violation |
| `key_python` | `uds_keycalc` against Python's `hmac` for several secret lengths and levels |

The simulated flash rejects programming a byte twice without an erase, so every test also checks
that no retry or error path writes flash twice.

Line coverage of the library by the test suite: ISO-TP 99 %, UDS server 99 %, HMAC / CRC 100 %.

**Mutation check.** Ten deliberate bugs were put into the server one at a time (security check
removed from erase / download / DID write, unlock kept after a session change, repeated block
programmed again, seed reusable, no lockout, transfer beyond the announced size, erase not
consumed by a download, S3 timeout ignored). The unit tests detect all ten; the fuzz invariants
independently detect the four that break a safety property (unlocked erase, protected DID write,
double programming, overflow of the download).

## Limitations and next steps

- Classic CAN with normal addressing; CAN FD (64-byte frames) and extended / mixed addressing are not implemented.
- One security level; no ReadMemoryByAddress, DTC services (0x14 / 0x19) or 0x78 "response pending".
- The SocketCAN example keeps the "flash" in RAM; on a microcontroller the platform callbacks
  call the flash driver, which also handles the page size and alignment.
- ISO-TP uses a 4-bit sequence number, so losing exactly 16 consecutive frames is invisible to
  the transport; the CRC check routine detects it before the image is accepted.
- The HMAC secret is a single shared value in this example; production systems use one key per
  ECU (derived from a master key and the serial number) in protected storage, or certificate-based
  authentication (0x29).

## License

MIT — see [LICENSE](LICENSE).
