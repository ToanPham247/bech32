"""Runnable demo: encode and decode a SegWit (bc1...) address.

Run it with:

    python example.py
"""

import bech32


def main() -> None:
    # A 20-byte witness program (a P2WPKH hash) as raw bytes.
    witness_program = bytes.fromhex("751e76e8199196d454941c45d1b3a323f1433bd6")

    # --- Encode a version-0 SegWit address (uses bech32) -------------------
    address = bech32.encode("bc", 0, list(witness_program))
    print("Encoded v0 address :", address)

    # --- Decode it back ----------------------------------------------------
    witver, program = bech32.decode("bc", address)
    print("Witness version    :", witver)
    print("Witness program    :", bytes(program).hex())
    assert witver == 0
    assert bytes(program) == witness_program

    # --- Version 1 (Taproot) uses bech32m ---------------------------------
    taproot = bech32.encode("bc", 1, list(witness_program))
    print("Encoded v1 address :", taproot)
    v, prog = bech32.decode("bc", taproot)
    print("Taproot version    :", v)
    assert v == 1

    # --- Raw bech32 layer: encode arbitrary data with a custom HRP ---------
    data5 = bech32.convertbits(b"hi", 8, 5)
    raw = bech32.bech32_encode("cosmos", data5, "bech32")
    print("Raw bech32 string  :", raw)
    hrp, back = bech32.bech32_decode(raw)
    print("Decoded HRP        :", hrp)
    print("Round-trip bytes   :", bytes(bech32.convertbits(back, 5, 8, False)))


if __name__ == "__main__":
    main()
