# Bug hunt report - SHA256-Inspector (btc_stratum_inspector.py)

Date: 2026-12-15
Scope: deep review of `btc_stratum_inspector.py` (single-file, stdlib-only Stratum v1
inspector) plus the new `tests/test_inspector.py` regression suite.

The working tree already contained uncommitted multi-coin work (BCH/XEC CashAddr,
DGB/XEC address formats, XEC 2-decimal amounts) before this review. It was kept,
built upon, and is included in the commit that carries these fixes.

## Bugs found and fixed

### BH-01 - Wrong coin detection for public pools on port 3333
- File: `btc_stratum_inspector.py:1298-1330` (`detect_coin` / `is_local_host`)
- Description: the port-to-coin fallback (`3333: BCH`) was applied to every host.
  `public-pool.io:3333` and `stratum.braiins.com:3333` are Bitcoin pools but were
  classified as BCH, so their payout scripts were rendered as CashAddr.
- Impact: misleading address/coin display on ordinary BTC pools (the tool's whole
  purpose is showing who gets paid).
- Fix: port mapping only applies to loopback/private/local hosts
  (`is_local_host`, `ipaddress` stdlib), matching README ("when using a local host").
- Verification: `CoinDetectionTests.test_public_host_is_not_guessed_by_port`,
  `test_local_host_uses_port`, `test_host_keywords_win`.

### BH-02 - Pool-controlled extranonce2_size unvalidated
- File: `btc_stratum_inspector.py:1176-1183` (`parse_subscribe_result`)
- Description: `int(result[2])` accepted negative or huge values.
  `build_coinbase` then does `b"\x00" * max(0, size)`, so a malicious/broken pool
  could force a multi-GB allocation (`MemoryError`/OOM) or produce a negative size
  that breaks later size comparisons.
- Impact: memory exhaustion / crash driven by remote JSON.
- Fix: clamp to `0..32` bytes.
- Verification: `SubscribeTests.test_parse_subscribe_clamps_extranonce2_size`.

### BH-03 - Extranonce1 detection could be a nibble-shifted false positive
- File: `btc_stratum_inspector.py:897` (`decode_coinbase`)
- Description: `b2h(extranonce1) in b2h(full)` compares hex strings; a match can
  start at an odd nibble offset (e.g. extranonce1 `ab` matches script bytes
  `0a bc`), reporting `extranonce1_found: true` when the byte string is absent.
- Impact: wrong "extranonce1 found" / placeholder inference in the coinbase report.
- Fix: byte containment `extranonce1 in full`.
- Verification: `CoinbaseTests.test_extranonce1_found_is_byte_containment`.

### BH-04 - Blank keep-alive lines caused unbounded recursion
- File: `btc_stratum_inspector.py:1086-1110` (`recv_message`)
- Description: empty lines were skipped via `return self.recv_message()`. A pool
  sending thousands of `\n` drives the Python recursion limit (RecursionError).
- Impact: remote-triggerable crash of an otherwise healthy session.
- Fix: iterate in a `while True` loop instead of recursing.
- Verification: `RecvMessageTests.test_skips_blank_lines_without_recursion`
  (5000 blank lines in one chunk).

### BH-05 - Truncated transaction silently accepted (fake locktime)
- File: `btc_stratum_inspector.py:750-757` (`parse_tx`)
- Description: when fewer than 4 bytes remained, `locktime` was set to `None` and
  the parse "succeeded", contradicting the code's own comment ("better fail
  loudly"). A pool sending a truncated coinbase could yield a bogus txid/report.
- Impact: silent data corruption / misleading output.
- Fix: raise `ValueError("tx truncated in locktime")`.
- Verification: `TxParsingTests.test_truncated_tx_raises_valueerror` (every
  truncation of a witness tx now raises ValueError).

### BH-06 - Malformed pool hex crashed text rendering
- File: `btc_stratum_inspector.py:1540` (`print_report`) and `inspect_pool` ntime
- Description: `int(n.get('version','0'),16)` and `int(notify["ntime"],16)` were
  unguarded. Non-hex values from a pool aborted the whole inspection (JSON mode
  was fine, human mode crashed).
- Impact: remote-triggerable crash / lost report.
- Fix: new `hex_to_int` / `_hex_to_utc` helpers that return `None` instead of raising.
- Verification: end-to-end mock-pool run plus `python3 -m py_compile`.

### BH-07 - Operator precedence trap in OP_RETURN extraction
- File: `btc_stratum_inspector.py:624-628` (`extract_op_return_data`)
- Description: `A and B or C` was evaluated as `(A and B) or C`; the index guard
  only protected one branch. Current behavior happened to be equivalent, but any
  edit to the branches could turn it into an `IndexError`.
- Impact: latent crash on adversarial OP_RETURN scripts.
- Fix: explicit parentheses with a single index guard.
- Verification: `OpReturnTests` (standard commitment, empty, non-push, truncated push).

### BH-08 - TCP socket leaked when the TLS handshake fails
- File: `btc_stratum_inspector.py:1050-1061` (`StratumClient.connect`)
- Description: if `ctx.wrap_socket(...)` raised, the raw socket was never closed
  and `self.sock` stayed `None`, so `close()` could not release it.
- Impact: fd leak (low, one-shot CLI, but real).
- Fix: close the raw socket before re-raising.
- Verification: code review; no fd test harness.

## Residual risks / not fixed

- `h2b()` left-pads odd-length hex (`"abc" -> 0a bc`). For byte strings this is
  semantically wrong; it silently corrupts pool-provided odd-length fields.
  Changing it to raise could break pools that currently "work", so it is
  documented instead of changed.
- `parse_notify` does `bool(params[8])`: a pool sending the string `"false"`
  would be read as `True`. Stratum v1 specifies a JSON boolean.
- `bits_to_target` ignores Bitcoin's negative/overflow nBits checks; difficulty
  display for malformed nBits can be nonsense (no crash).
- `StratumClient._stash` queue is unbounded: a pool that floods notifications
  while a response is awaited can grow memory (bounded per message by the 2 MB
  line cap, not in total).
- `--tls` + `--no-tls` together silently prefers `--tls`.
- No network/TLS integration test against real pools was run (offline review).

## Verification commands

```bash
cd /home/e/Descargas/SHA256-Inspector
python3 -m py_compile btc_stratum_inspector.py
python3 -m unittest discover -s tests -v   # 27 tests, OK
python3 btc_stratum_inspector.py --list
# end-to-end against a local mock Stratum server (subscribe/authorize/notify):
# exit 0, ok True, coin BTC, BIP34 height 800000, P2WPKH output decoded.
```
