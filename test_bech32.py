"""Tests for the bech32 / bech32m implementation.

Includes the official BIP-173 and BIP-350 test vectors, round-trips,
mixed-case rejection and bad-checksum rejection. Run with:

    python -m pytest -q
"""

import pytest

import bech32


# ---------------------------------------------------------------------------
# Valid checksum strings (BIP-173 bech32 + BIP-350 bech32m)
# ---------------------------------------------------------------------------

VALID_BECH32 = [
    "A12UEL5L",
    "a12uel5l",
    "an83characterlonghumanreadablepartthatcontainsthenumber1andthe"
    "excludedcharactersbio1tt5tgs",
    "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
    "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
    "?1ezyfcl",
]

VALID_BECH32M = [
    "A1LQFN3A",
    "a1lqfn3a",
    "an83characterlonghumanreadablepartthatcontainsthetheexcluded"
    "charactersbioandnumber11sg7hg6",
    "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
    "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
    "?1v759aa",
]


@pytest.mark.parametrize("s", VALID_BECH32)
def test_valid_bech32_decodes(s):
    hrp, data = bech32.bech32_decode(s)
    assert hrp is not None
    assert data is not None
    # A known short vector with an empty data part.
    if s.lower() == "a12uel5l":
        assert hrp == "a"
        assert data == []


@pytest.mark.parametrize("s", VALID_BECH32M)
def test_valid_bech32m_decodes(s):
    hrp, data = bech32.bech32_decode(s)
    assert hrp is not None
    assert data is not None


# ---------------------------------------------------------------------------
# Invalid strings must be rejected
# ---------------------------------------------------------------------------

INVALID = [
    # Bad checksum (mutated last char of A12UEL5L).
    "A12UEL5X",
    # Invalid data character: 'b' is not in the bech32 charset.
    "x1b4n0q5v",
    # No separator "1" at all.
    "pzry9x8gf2tvdw0s3jn54khce6mua7l",
    # Empty HRP (separator at position 0).
    "1qzzfhee",
    # Too short: fewer than 6 checksum characters after the separator.
    "li1dgmt3",
    # Checksum was calculated with the uppercase form of the HRP (BIP-173).
    "A1G7SGD8",
]


@pytest.mark.parametrize("s", INVALID)
def test_invalid_strings_rejected(s):
    assert bech32.bech32_decode(s) == (None, None)


def test_mixed_case_rejected():
    # A valid bech32m string, but with mixed upper/lower case -> rejected.
    mixed = "A1LQFN3a"
    assert bech32.bech32_decode(mixed) == (None, None)


def test_bad_checksum_rejected():
    # Flip one character of a valid string.
    good = "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw"
    bad = good[:-1] + ("v" if good[-1] != "v" else "u")
    assert bech32.bech32_decode(bad) == (None, None)


def test_max_length_roundtrip():
    # Longest valid bech32 string is 90 chars: hrp(2) + '1' + data + checksum(6).
    hrp = "bc"
    data = [0] * 81
    s = bech32.bech32_encode(hrp, data)
    assert len(s) == 90
    hrp2, data2 = bech32.bech32_decode(s)
    assert hrp2 == hrp
    assert data2 == data


def test_overlong_string_rejected():
    # Any string longer than 90 characters is invalid per BIP-173, even with a
    # structurally valid checksum.
    over = bech32.bech32_encode("bc", [0] * 100)
    assert len(over) > 90
    assert bech32.bech32_decode(over) == (None, None)


# ---------------------------------------------------------------------------
# SegWit address vectors (BIP-173 / BIP-350)
# ---------------------------------------------------------------------------

SEGWIT_VECTORS = [
    # (address, hrp, witver, program_hex)
    (
        "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
        "bc",
        0,
        "751e76e8199196d454941c45d1b3a323f1433bd6",
    ),
    (
        "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
        "tb",
        0,
        "1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
    ),
    (
        "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0"
        "c5xw7kt5nd6y",
        "bc",
        1,
        "751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c4"
        "5d1b3a323f1433bd6",
    ),
    ("BC1SW50QGDZ25J", "bc", 16, "751e"),
    (
        "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs",
        "bc",
        2,
        "751e76e8199196d454941c45d1b3a323",
    ),
]


@pytest.mark.parametrize("addr,hrp,witver,prog_hex", SEGWIT_VECTORS)
def test_segwit_decode(addr, hrp, witver, prog_hex):
    ver, prog = bech32.decode(hrp, addr)
    assert ver == witver
    assert bytes(prog).hex() == prog_hex


@pytest.mark.parametrize("addr,hrp,witver,prog_hex", SEGWIT_VECTORS)
def test_segwit_encode_roundtrip(addr, hrp, witver, prog_hex):
    prog = list(bytes.fromhex(prog_hex))
    encoded = bech32.encode(hrp, witver, prog)
    assert encoded is not None
    # Re-encoding must match the canonical (lower-cased) address.
    assert encoded == addr.lower()
    ver2, prog2 = bech32.decode(hrp, encoded)
    assert ver2 == witver
    assert prog2 == prog


def test_invalid_segwit_wrong_hrp():
    # A valid testnet address, but decoded with the "bc" HRP -> rejected.
    tb_addr = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty"
    assert bech32.decode("bc", tb_addr) == (None, None)


def test_invalid_segwit_version0_with_bech32m_checksum():
    # A version-0 program is only valid under bech32; forcing bech32m must fail.
    prog5 = bech32.convertbits(
        list(bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6")), 8, 5
    )
    wrong = bech32.bech32_encode("bc", [0] + prog5, "bech32m")
    assert bech32.decode("bc", wrong) == (None, None)


def test_invalid_segwit_version1_with_bech32_checksum():
    # A version-1 program is only valid under bech32m; forcing bech32 must fail.
    prog5 = bech32.convertbits(
        list(bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6")), 8, 5
    )
    wrong = bech32.bech32_encode("bc", [1] + prog5, "bech32")
    assert bech32.decode("bc", wrong) == (None, None)


def test_invalid_segwit_program_too_short():
    # A 1-byte witness program is below the 2-byte minimum.
    prog5 = bech32.convertbits([0x00], 8, 5)
    bad = bech32.bech32_encode("bc", [0] + prog5, "bech32")
    assert bech32.decode("bc", bad) == (None, None)


def test_invalid_segwit_version_out_of_range():
    # Witness version 17 is out of the valid 0..16 range.
    prog5 = bech32.convertbits(list(bytes.fromhex("751e")), 8, 5)
    bad = bech32.bech32_encode("bc", [17] + prog5, "bech32m")
    assert bech32.decode("bc", bad) == (None, None)


def test_segwit_version0_uses_bech32_not_bech32m():
    prog = list(bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6"))
    addr = bech32.encode("bc", 0, prog)
    # Decoding as raw bech32 must succeed under the bech32 (const 1) spec.
    _hrp, _data, spec = bech32._bech32_decode(addr)
    assert spec == "bech32"


def test_segwit_version1_uses_bech32m():
    prog = list(bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6"))
    addr = bech32.encode("bc", 1, prog)
    _hrp, _data, spec = bech32._bech32_decode(addr)
    assert spec == "bech32m"


# ---------------------------------------------------------------------------
# convertbits
# ---------------------------------------------------------------------------

def test_convertbits_roundtrip():
    data = list(b"hello bech32")
    five = bech32.convertbits(data, 8, 5, True)
    assert five is not None
    back = bech32.convertbits(five, 5, 8, False)
    assert back == data


def test_convertbits_rejects_out_of_range():
    # 256 does not fit in 8 bits.
    assert bech32.convertbits([256], 8, 5, True) is None


def test_convertbits_no_pad_leftover_rejected():
    # A single 5-bit value cannot be regrouped into whole 8-bit bytes
    # without padding.
    assert bech32.convertbits([1], 5, 8, False) is None


# ---------------------------------------------------------------------------
# Low-level checksum helpers
# ---------------------------------------------------------------------------

def test_create_and_verify_checksum():
    hrp = "bc"
    data = bech32.convertbits(list(bytes.fromhex("751e")), 8, 5)
    data = [16] + data  # witver 16 style payload
    checksum = bech32.bech32_create_checksum(hrp, data, "bech32m")
    assert len(checksum) == 6
    full = data + checksum
    assert bech32.bech32_verify_checksum(hrp, full) == "bech32m"


def test_encode_matches_manual_charset():
    # Encoding empty data with hrp 'a' must reproduce the A12UEL5L vector.
    assert bech32.bech32_encode("a", []) == "a12uel5l"


def test_unknown_spec_raises():
    with pytest.raises(ValueError):
        bech32.bech32_encode("bc", [0], spec="bech99")
