# SHA256-Inspector

Repo: https://github.com/0c0d3/SHA256-Inspector

Note: This inspector supports BTC, DGB, BCH and XEC. It connects to each pool's Stratum V1 port and decodes the coinbase (job, txid, outputs, pool tag).

- BTC: base58 (P2PKH/P2SH) and Bech32/Bech32m (segwit).
- DGB: base58 (`D…`) and Bech32 (`dgb1…`).
- BCH: CashAddr (`bitcoincash:…`).
- XEC: CashAddr (`ecash:…`), amounts shown in XEC (2 decimals).

Every payout output is decoded from its script with the coin's own address format (no
assumptions). The coin is detected from the hostname, or from the Stratum V1 port when using
a local host (`3333` BCH, `3334` BTC, `3335` DGB, `3336` XEC), so
`--host 127.0.0.1 --port 3336` works too.

## Help
python3 btc_stratum_inspector.py --help

example pools
python3 btc_stratum_inspector.py --list

inspect a BTC pool
python3 btc_stratum_inspector.py --host solo.ckpool.org --port 3333 --worker your_wallet

JSON output
python3 btc_stratum_inspector.py --host solo.ckpool.org --port 3333 --json

debug mode
python3 btc_stratum_inspector.py --host solo.ckpool.org --port 3333 --debug

```bash
python3 btc_stratum_inspector.py --host solo.ckpool.org --port 3333 --worker bc1qxrcyzqguzkkpc7a5m0kjgdmywk3qzvklnmkkym
==============================================================================
Pool: solo.ckpool.org
Note: custom
==============================================================================
┌────────────────────────────────────────────────────────────────────────────┐
│                                 Connection                                 │
├────────────────────────────────────────────────────────────────────────────┤
│ Tool:      btc-stratum-inspector 0.1.0                                     │
│ Target:    solo.ckpool.org:3333  tls=False                                 │
│ Worker:    bc1qxrcyzqguzkkpc7a5m0kjgdmywk3qzvklnmkkym                      │
│ Time:      2026-12-06 13:06:29 UTC                                         │
│ Network:   mainnet (address encoding assumption)                           │
└────────────────────────────────────────────────────────────────────────────┘

┌────────────────────────────────────────────────────────────────────────────┐
│                        Stratum Job (mining.notify)                         │
├────────────────────────────────────────────────────────────────────────────┤
│ Job ID:     6b10100e00002f63                                               │
│ Version:    20000000  (int 536870912)                                      │
│ nBits:      1701f0a3  -> difficulty 145.09 T                               │
│ nTime:      6b155dd1  -> 2026-12-06 13:06:25 UTC                           │
│ Clean jobs: True                                                           │
│ Prevhash:   4ce8e30359351bf83c871769c8fb818b6296166d0001150400000000000000 │
│ 00                                                                         │
│ Prevhash*:  0000000000000000041501006d1696628b81fbc86917873cf81b355903e3e8 │
│ 4c                                                                         │
│ Merkle br.: 5 item(s)                                                      │
│ coinb1:     58 bytes   coinb2: 145 bytes                                   │
│ extranonce1:23e0176c  extranonce2_size=8                                   │
└────────────────────────────────────────────────────────────────────────────┘

┌────────────────────────────────────────────────────────────────────────────┐
│                            Coinbase Transaction                            │
├────────────────────────────────────────────────────────────────────────────┤
│ Txid:       dc75bc351e5342dee42981cccdeff32c4a02d330cf4a5ae1e0ede9ed747344 │
│ 7c                                                                         │
│ Wtxid:      dc75bc351e5342dee42981cccdeff32c4a02d330cf4a5ae1e0ede9ed747344 │
│ 7c                                                                         │
│ Size:       215 bytes  (stripped 215, weight 860)                          │
│ Version:    1  locktime=979014                                             │
│ Coinbase:   True  BIP34 height=979015                                      │
│ Output sum: 3.12534485 BTC (312,534,485 sat)                               │
│ Merkle root (computed): 489c5c37b15d548aa997cbffd63c2a4d1c562ddf766e484d58 │
│ 1b29d4db87b0a4                                                             │
│ Tag (utf8): ckpool.org/                                                    │
│ Tag (hex):  636b706f6f6c2e6f72672f                                         │
│ Extranonce1 found in coinbase: True                                        │
│ Extranonce2 placeholder: 0000000000000000                                  │
└────────────────────────────────────────────────────────────────────────────┘

┌────────────────────────────────────────────────────────────────────────────┐
│                         Coinbase scriptSig Pushes                          │
├────────────────────────────────────────────────────────────────────────────┤
│ #0 len=3: G..                                                              │
│     hex: 47f00e                                                            │
│ #1 len=0:                                                                  │
│ #2 len=4: .].k                                                             │
│     hex: d15d156b                                                          │
│ #3 len=4: .q.;                                                             │
│     hex: 9071923b                                                          │
│ #4 len=12: #..l........                                                    │
│     hex: 23e0176c0000000000000000                                          │
│ #5 len=10: ckpooluw/                                                      │
│     hex: 636b706f6f6c1375772f                                              │
│ #6 len=11: ckpool.org/                                                     │
│     hex: 636b706f6f6c2e6f72672f                                            │
└────────────────────────────────────────────────────────────────────────────┘

┌────────────────────────────────────────────────────────────────────────────┐
│                      Coinbase Outputs (who gets paid)                      │
├────────────────────────────────────────────────────────────────────────────┤
│ Outputs: 3  Total: 3.12534485 BTC (312,534,485 sat)                        │
│                                                                            │
│ -- Output #0 --                                                            │
│   Value:    3.06283796 BTC (306,283,796 sat)                               │
│   Type:     p2wpkh_v0                                                      │
│   Address:  bc1qxrcyzqguzkkpc7a5m0kjgdmywk3qzvklnmkkym                     │
│   ASM:      OP_0 30f041011c15ac1c7bb4dbed24376475a20132df                  │
│   script:   001430f041011c15ac1c7bb4dbed24376475a20132df                   │
│                                                                            │
│ -- Output #1 --                                                            │
│   Value:    0.06250689 BTC (6,250,689 sat)                                 │
│   Type:     p2wpkh_v0                                                      │
│   Address:  bc1q28kkr5hk4gnqe3evma6runjrd2pvqyp8fpwfzu                     │
│   ASM:      OP_0 51ed61d2f6aa260cc72cdf743e4e436a82c01027                  │
│   script:   001451ed61d2f6aa260cc72cdf743e4e436a82c01027                   │
│                                                                            │
│ -- Output #2 --                                                            │
│   Value:    0.00000000 BTC (0 sat)                                         │
│   Type:     witness_commitment                                             │
│   Commit:   11e3e915392eef57a4a7313ef36dd213dec3a4f1b4875b244aec8650a0c715 │
│ cc                                                                         │
│   ASM:      OP_RETURN aa21a9ed11e3e915392eef57a4a7313ef36dd213dec3a4f1b487 │
│ 5b244aec8650a0c715cc                                                       │
│   script:   6a24aa21a9ed11e3e915392eef57a4a7313ef36dd213dec3a4f1b4875b244a │
│ ec8650a0c715cc                                                             │
│                                                                            │
└────────────────────────────────────────────────────────────────────────────┘

┌────────────────────────────────────────────────────────────────────────────┐
│                              Witness / Notes                               │
├────────────────────────────────────────────────────────────────────────────┤
│ No witness data decoded (or non-witness coinbase).                         │
│                                                                            │
│ Witness commitment present: pool is signaling SegWit block template.       │
└────────────────────────────────────────────────────────────────────────────┘

What to check:
  - Does the payout address belong to YOU (solo) or to the pool you trust?
  - Does the coinbase tag identify the pool you intended to mine on?
  - Is there a witness commitment? (normal for modern BTC blocks)
  - Compare height/prevhash with a block explorer to confirm it's mainnet.
  - If a pool serves unexpected templates/tags/addresses, treat as a red flag.
```
