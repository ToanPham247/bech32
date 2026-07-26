# bech32

![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)
![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)


A small, dependency-free Python implementation of **Bech32** and **Bech32m**
address encoding — the checksummed base-32 format defined by
[BIP-173](https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki) and
[BIP-350](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki).

## What & why

Bech32 encodes binary data into the lower-case alphanumeric alphabet
`qpzry9x8gf2tvdw0s3jn54khce6mua7l` together with a BCH checksum. The checksum
is designed so that a **single mistyped character** — and most short bursts of
errors — are *detected* instead of silently accepted. That makes the format
much safer for humans to read out loud, copy by hand and re-type.

It is the encoding behind:

- **Bitcoin SegWit addresses** — `bc1...` (mainnet), `tb1...` (testnet).
- **Taproot / SegWit v1+** — same look, but with the stronger **Bech32m**
  checksum constant.
- **Cosmos-style account addresses** — e.g. `cosmos1...`, using the raw
  Bech32 layer with a custom human-readable part (HRP).

This library is **pure standard library** — no third-party dependencies — so
it runs anywhere Python does and its tests run fully offline.

## Usage

```python
import bech32

# --- SegWit convenience layer (witness version + program bytes) ---
witness_program = bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6")

address = bech32.encode("bc", 0, list(witness_program))
# -> 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'

witver, program = bech32.decode("bc", address)
# -> witver == 0, bytes(program).hex() == '751e...433bd6'

# Version 1+ automatically uses Bech32m (Taproot):
taproot = bech32.encode("bc", 1, list(witness_program))

# --- Raw Bech32 layer (any HRP, any 5-bit data) ---
data5 = bech32.convertbits(b"hi", 8, 5)          # bytes -> 5-bit groups
raw = bech32.bech32_encode("cosmos", data5, "bech32")
hrp, back = bech32.bech32_decode(raw)            # -> ('cosmos', [...])
```

Run the bundled demo:

```bash
python example.py
```

## API

| Function | Description |
| --- | --- |
| `bech32_encode(hrp, data, spec="bech32")` | Encode an HRP + list of 5-bit ints. `spec` is `"bech32"` (const 1) or `"bech32m"` (const `0x2bc830a3`). |
| `bech32_decode(bech)` | Decode to `(hrp, data)`; returns `(None, None)` on bad checksum, charset, length or mixed case. `data` excludes the checksum. |
| `convertbits(data, frombits, tobits, pad=True)` | General base converter (e.g. 8-bit ↔ 5-bit). Returns `None` on invalid input. |
| `encode(hrp, witver, witprog)` | SegWit encode: witness version + program bytes → address (Bech32 for v0, Bech32m for v1+). |
| `decode(hrp, addr)` | SegWit decode → `(witness_version, program)`, enforcing SegWit rules; `(None, None)` on any violation. |
| `bech32_polymod(values)` | Low-level BCH checksum polymod over 5-bit values. |
| `bech32_create_checksum(hrp, data, spec)` | Compute the 6-symbol checksum. |
| `bech32_verify_checksum(hrp, data)` | Return the matching spec name, or `None`. |

`CHARSET`, `BECH32_CONST` (1) and `BECH32M_CONST` (`0x2bc830a3`) are exported
as module constants.

## Tests

The test suite includes the official BIP-173 / BIP-350 vectors (valid and
invalid), SegWit address round-trips, mixed-case and bad-checksum rejection,
and `convertbits` edge cases.

```bash
python -m pytest -q
```

## License

[MIT](LICENSE) © 2025 SavaxETH