"""Bech32 and Bech32m address encoding (BIP-173 / BIP-350).

Bech32 is a checksummed base-32 encoding designed for cryptocurrency
addresses. It packs data into the lower-case alphanumeric alphabet
``qpzry9x8gf2tvdw0s3jn54khce6mua7l``, guaranteeing that a single mistyped
character (and many multi-character slips) is *detected* rather than silently
accepted — which makes it far safer for humans to read aloud, write down and
re-type. It is the format behind Bitcoin SegWit addresses (``bc1...``) and
Cosmos-style bech32 account addresses. Bech32m (BIP-350) is a drop-in variant
with a stronger checksum constant, used for SegWit version 1+ (Taproot).

This module is pure standard-library Python and has no external dependencies.
"""

from __future__ import annotations

from typing import Iterable, List, Optional, Tuple

__all__ = [
    "CHARSET",
    "BECH32_CONST",
    "BECH32M_CONST",
    "bech32_polymod",
    "bech32_hrp_expand",
    "bech32_verify_checksum",
    "bech32_create_checksum",
    "bech32_encode",
    "bech32_decode",
    "convertbits",
    "encode",
    "decode",
]

# The Bech32 character set (BIP-173). Index i maps a 5-bit value -> character.
CHARSET: str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

# Checksum constants that the polymod must equal for a valid string.
BECH32_CONST: int = 1
BECH32M_CONST: int = 0x2BC830A3

# Maximum length of a full bech32 string as defined by BIP-173.
_MAX_BECH32_LENGTH = 90


def bech32_polymod(values: Iterable[int]) -> int:
    """Compute the BCH checksum polymod over a sequence of 5-bit values."""
    generator = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for i in range(5):
            chk ^= generator[i] if ((top >> i) & 1) else 0
    return chk


def bech32_hrp_expand(hrp: str) -> List[int]:
    """Expand the human-readable part into 5-bit values for checksumming."""
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _checksum_const(spec: str) -> int:
    """Return the checksum constant for a spec name, validating the name."""
    if spec == "bech32":
        return BECH32_CONST
    if spec == "bech32m":
        return BECH32M_CONST
    raise ValueError(f"unknown spec {spec!r}: expected 'bech32' or 'bech32m'")


def bech32_verify_checksum(hrp: str, data: List[int]) -> Optional[str]:
    """Return the spec name a checksum matches, or ``None`` if it is invalid.

    ``data`` must include the trailing 6-symbol checksum.
    """
    const = bech32_polymod(bech32_hrp_expand(hrp) + data)
    if const == BECH32_CONST:
        return "bech32"
    if const == BECH32M_CONST:
        return "bech32m"
    return None


def bech32_create_checksum(hrp: str, data: List[int], spec: str = "bech32") -> List[int]:
    """Create the 6-symbol checksum for ``hrp`` and ``data`` under ``spec``."""
    const = _checksum_const(spec)
    values = bech32_hrp_expand(hrp) + data
    polymod = bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ const
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def bech32_encode(hrp: str, data: List[int], spec: str = "bech32") -> str:
    """Encode a human-readable part and a list of 5-bit values into a string.

    ``spec`` selects the checksum constant: ``"bech32"`` (BIP-173, const 1) or
    ``"bech32m"`` (BIP-350, const 0x2bc830a3).
    """
    combined = data + bech32_create_checksum(hrp, data, spec)
    return hrp + "1" + "".join(CHARSET[d] for d in combined)


def _bech32_decode(bech: str) -> Tuple[Optional[str], Optional[List[int]], Optional[str]]:
    """Internal decode that also reports which spec's checksum matched."""
    # Reject non-printable / out-of-range characters and mixed case.
    if any(ord(x) < 33 or ord(x) > 126 for x in bech):
        return (None, None, None)
    if bech.lower() != bech and bech.upper() != bech:
        return (None, None, None)

    bech = bech.lower()
    if len(bech) > _MAX_BECH32_LENGTH:
        return (None, None, None)

    pos = bech.rfind("1")
    # Need at least a 1-char HRP, the separator, and a 6-char checksum.
    if pos < 1 or pos + 7 > len(bech):
        return (None, None, None)

    if not all(x in CHARSET for x in bech[pos + 1:]):
        return (None, None, None)

    hrp = bech[:pos]
    data = [CHARSET.find(x) for x in bech[pos + 1:]]
    spec = bech32_verify_checksum(hrp, data)
    if spec is None:
        return (None, None, None)
    # Strip the 6-symbol checksum from the returned payload.
    return (hrp, data[:-6], spec)


def bech32_decode(bech: str) -> Tuple[Optional[str], Optional[List[int]]]:
    """Decode a bech32/bech32m string into ``(hrp, data)``.

    Returns ``(None, None)`` if the checksum, charset, length or case is
    invalid. ``data`` is the list of 5-bit values *without* the checksum.
    """
    hrp, data, _spec = _bech32_decode(bech)
    return (hrp, data)


def convertbits(
    data: Iterable[int], frombits: int, tobits: int, pad: bool = True
) -> Optional[List[int]]:
    """Regroup a sequence of integers from ``frombits`` to ``tobits`` per value.

    Used to convert between 8-bit bytes and 5-bit bech32 groups. Returns
    ``None`` on invalid input (out-of-range value, or leftover bits when
    ``pad`` is ``False``).
    """
    acc = 0
    bits = 0
    ret: List[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def decode(hrp: str, addr: str) -> Tuple[Optional[int], Optional[List[int]]]:
    """Decode a SegWit-style address into ``(witness_version, program)``.

    Enforces the SegWit rules: expected human-readable part, program length
    (2..40 bytes; exactly 20 or 32 for version 0), witness version 0..16, and
    the spec/version pairing (v0 -> bech32, v1+ -> bech32m). Returns
    ``(None, None)`` on any violation.
    """
    hrpgot, data, spec = _bech32_decode(addr)
    if hrpgot != hrp or data is None:
        return (None, None)
    if len(data) == 0:
        return (None, None)
    decoded = convertbits(data[1:], 5, 8, False)
    if decoded is None or len(decoded) < 2 or len(decoded) > 40:
        return (None, None)
    witver = data[0]
    if witver > 16:
        return (None, None)
    if witver == 0 and len(decoded) not in (20, 32):
        return (None, None)
    if witver == 0 and spec != "bech32":
        return (None, None)
    if witver != 0 and spec != "bech32m":
        return (None, None)
    return (witver, decoded)


def encode(hrp: str, witver: int, witprog: List[int]) -> Optional[str]:
    """Encode a SegWit ``(witness_version, program)`` pair into an address.

    Uses bech32 for witness version 0 and bech32m for versions 1..16. Returns
    ``None`` if the resulting address would not decode back cleanly (an
    internal sanity round-trip).
    """
    spec = "bech32" if witver == 0 else "bech32m"
    five_bit = convertbits(witprog, 8, 5)
    if five_bit is None:
        return None
    ret = bech32_encode(hrp, [witver] + five_bit, spec)
    if decode(hrp, ret) == (None, None):
        return None
    return ret
