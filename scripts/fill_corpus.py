#!/usr/bin/env python3
"""Fill the corpus templates under tests/templates/ with fictional values.

The templates hold placeholders such as {BTC_BECH32}, {IBAN_DE:spaced} or
{CARD_BAD}. This script replaces each with a value made up for the test:
valid by checksum for the valid kinds, broken on purpose for the BAD kinds,
then disguised as the suffix says. Expected values get the canonical form
the crate reports. The output is deterministic (seeded per entry id), so
running it again gives the same files.

    python3 scripts/fill_corpus.py

Needs pycryptodome (Keccak-256, for EIP-55 checksums). Everything else is
here: base58check, bech32 and bech32m, TON's CRC-16, Luhn, IBAN mod-97,
BIP-39 checksums (word list in data/bip39-english.txt).
"""

import base64
import hashlib
import json
import random
import re
import sys
from pathlib import Path

from Crypto.Hash import keccak

ROOT = Path(__file__).resolve().parent.parent
WORDS = (ROOT / "data" / "bip39-english.txt").read_text().split()
assert len(WORDS) == 2048

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
XRP58 = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"


def sha256(b):
    return hashlib.sha256(b).digest()


def b58encode(data, alphabet=B58):
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = alphabet[r] + out
    pad = len(data) - len(data.lstrip(b"\0"))
    return alphabet[0] * pad + out


def b58check(version, payload, alphabet=B58):
    raw = bytes([version]) + payload
    return b58encode(raw + sha256(sha256(raw))[:4], alphabet)


# Bech32 (BIP-173) and bech32m (BIP-350).
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((top >> i) & 1) else 0
    return chk


def hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def convertbits(data, frombits, tobits):
    acc = bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def segwit(hrp, version, program):
    data = [version] + convertbits(program, 8, 5)
    const = 1 if version == 0 else 0x2BC830A3
    values = hrp_expand(hrp) + data
    pm = polymod(values + [0] * 6) ^ const
    checksum = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(CHARSET[d] for d in data + checksum)


def eip55(addr20):
    hexaddr = addr20.hex()
    k = keccak.new(digest_bits=256)
    k.update(hexaddr.encode())
    h = k.hexdigest()
    return "0x" + "".join(c.upper() if c.isalpha() and int(h[i], 16) >= 8 else c for i, c in enumerate(hexaddr))


def crc16_xmodem(data):
    crc = 0
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) if crc & 0x8000 else crc << 1
            crc &= 0xFFFF
    return crc


def ton_friendly(rnd, tag):
    raw = bytes([tag, 0]) + rnd.randbytes(32)
    return base64.urlsafe_b64encode(raw + crc16_xmodem(raw).to_bytes(2, "big")).decode()


def luhn_complete(prefix, length, rnd):
    digits = prefix + "".join(rnd.choice("0123456789") for _ in range(length - len(prefix) - 1))
    for check in "0123456789":
        if luhn_ok(digits + check):
            return digits + check
    raise AssertionError


def luhn_ok(number):
    total = 0
    for i, c in enumerate(reversed(number)):
        d = int(c)
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def iban(country, bban):
    numeric = "".join(str(int(c, 36)) for c in bban + country + "00")
    check = 98 - int(numeric) % 97
    return f"{country}{check:02d}{bban}"


def iban_ok(value):
    s = value[4:] + value[:4]
    return int("".join(str(int(c, 36)) for c in s)) % 97 == 1


def seed(rnd, words):
    bits = words * 11
    ent = bits * 32 // 33
    entropy = rnd.randbytes(ent // 8)
    cs = bin(int.from_bytes(sha256(entropy), "big"))[2:].zfill(256)[: bits - ent]
    b = bin(int.from_bytes(entropy, "big"))[2:].zfill(ent) + cs
    return " ".join(WORDS[int(b[i : i + 11], 2)] for i in range(0, bits, 11))


def digits(rnd, n):
    return "".join(rnd.choice("0123456789") for _ in range(n))


def alnum(rnd, n, chars="ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"):
    return "".join(rnd.choice(chars) for _ in range(n))


def flip_last(value, alphabet):
    last = value[-1]
    choices = [c for c in alphabet if c != last]
    return value[:-1] + choices[0]


def make(kind, rnd):
    """(text value, canonical value the crate reports)."""
    if kind == "BTC_P2PKH":
        v = b58check(0x00, rnd.randbytes(20))
    elif kind == "BTC_P2SH":
        v = b58check(0x05, rnd.randbytes(20))
    elif kind == "BTC_BECH32":
        v = segwit("bc", 0, rnd.randbytes(20))
    elif kind == "BTC_TAPROOT":
        v = segwit("bc", 1, rnd.randbytes(32))
    elif kind == "ETH":
        v = eip55(rnd.randbytes(20))
        # Make sure the address has letters in both cases.
        while v[2:].lower() == v[2:] or v[2:].upper() == v[2:]:
            v = eip55(rnd.randbytes(20))
    elif kind == "ETH_LOWER":
        a = rnd.randbytes(20)
        return "0x" + a.hex(), eip55(a)
    elif kind == "TRON":
        v = b58check(0x41, rnd.randbytes(20))
    elif kind == "TON":
        v = ton_friendly(rnd, rnd.choice([0x11, 0x51]))
    elif kind == "TON_RAW":
        v = "0:" + rnd.randbytes(32).hex()
    elif kind == "SOL":
        v = b58encode(rnd.randbytes(32))
        while len(v) < 43:
            v = b58encode(rnd.randbytes(32))
    elif kind == "LTC":
        v = b58check(rnd.choice([0x30, 0x32]), rnd.randbytes(20))
    elif kind == "LTC_BECH32":
        v = segwit("ltc", 0, rnd.randbytes(20))
    elif kind == "DOGE":
        v = b58check(0x1E, rnd.randbytes(20))
    elif kind == "XRP":
        v = b58check(0x00, rnd.randbytes(20), XRP58)
    elif kind == "SEED12":
        return seed(rnd, 12), ""
    elif kind == "SEED24":
        return seed(rnd, 24), ""
    elif kind.startswith("IBAN_") and kind != "IBAN_BAD":
        country = kind[5:]
        bban = {
            "DE": lambda: digits(rnd, 18),
            "GB": lambda: "DEMO" + digits(rnd, 14),
            "FR": lambda: digits(rnd, 10) + alnum(rnd, 11) + digits(rnd, 2),
            "ES": lambda: digits(rnd, 20),
            "PT": lambda: digits(rnd, 21),
            "BR": lambda: digits(rnd, 23) + "C1",
        }[country]()
        v = iban(country, bban)
        assert iban_ok(v)
    elif kind.startswith("CARD_") and kind != "CARD_BAD":
        prefix, length = {
            "VISA": ("4", 16),
            "MC": (rnd.choice(["51", "52", "53", "54", "55"]), 16),
            "AMEX": (rnd.choice(["34", "37"]), 15),
            "MIR": ("220" + rnd.choice("01234"), 16),
            "UNIONPAY": ("62", 16),
        }[kind[5:]]
        v = luhn_complete(prefix, length, rnd)
        return v, "**** " + v[-4:]
    # Broken look-alikes: reported as nothing.
    elif kind == "BTC_BAD":
        v = flip_last(b58check(0x00, rnd.randbytes(20)), B58)
    elif kind == "TRON_BAD":
        v = flip_last(b58check(0x41, rnd.randbytes(20)), B58)
    elif kind == "ETH_BADCASE":
        good = eip55(rnd.randbytes(20))
        letters = [i for i, c in enumerate(good) if i > 1 and c.isalpha()]
        i = letters[0]
        v = good[:i] + good[i].swapcase() + good[i + 1 :]
    elif kind == "HEX64":
        v = "0x" + rnd.randbytes(32).hex()
    elif kind == "SHA1":
        v = rnd.randbytes(20).hex()
    elif kind == "UUID":
        h = rnd.randbytes(16).hex()
        v = f"{h[:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:]}"
    elif kind == "B58_RANDOM":
        v = "".join(rnd.choice(B58) for _ in range(24))
    elif kind == "DIGITS16":
        v = digits(rnd, 16)
        while luhn_ok(v):
            v = digits(rnd, 16)
    elif kind == "CARD_BAD":
        v = luhn_complete("4", 16, rnd)
        v = v[:-1] + str((int(v[-1]) + 1) % 10)
    elif kind == "IBAN_BAD":
        v = iban("DE", digits(rnd, 18))
        v = v[:-1] + str((int(v[-1]) + 1) % 10)
    elif kind == "ORDER_ID":
        v = f"ORD-{rnd.randint(2024, 2026)}-{digits(rnd, 8)}"
    else:
        raise SystemExit(f"unknown placeholder {kind}")
    canonical = v.lower() if kind in ("BTC_BECH32", "BTC_TAPROOT", "LTC_BECH32") else v
    return v, canonical


FULLWIDTH = {c: chr(ord(c) + 0xFEE0) for c in map(chr, range(0x21, 0x7F))}


def disguise(value, how):
    if how == "":
        return value
    if how == "spaced":
        return " ".join(value[i : i + 4] for i in range(0, len(value), 4))
    if how == "dashed":
        return "-".join(value[i : i + 4] for i in range(0, len(value), 4))
    if how == "fullwidth":
        return "".join(FULLWIDTH.get(c, c) for c in value)
    if how == "zw":
        return "​".join(value[i : i + 4] for i in range(0, len(value), 4))
    if how == "split":
        half = len(value) // 2
        return value[:half] + " " + value[half:]
    if how == "upper":
        return value.upper()
    raise SystemExit(f"unknown disguise {how}")


PLACEHOLDER = re.compile(r"\{([A-Z0-9_]+)((?::[a-z]+)*)\}")


def fill(entry):
    rnd = random.Random(entry["id"])
    made = {}

    def value(kind):
        if kind not in made:
            made[kind] = make(kind, rnd)
        return made[kind]

    def text_sub(m):
        kind, suffix = m.group(1), m.group(2)
        v = value(kind)[0]
        for how in filter(None, suffix.split(":")):
            # A seed phrase is words: a disguise applies word by word.
            if kind.startswith("SEED") and how == "zw":
                v = " ".join("​".join(w[i : i + 3] for i in range(0, len(w), 3)) for w in v.split())
            else:
                v = disguise(v, how)
        return v

    out = dict(entry)
    out["text"] = PLACEHOLDER.sub(text_sub, entry["text"])
    if "expect" in entry:
        expect = []
        for e in entry["expect"]:
            e = dict(e)
            m = PLACEHOLDER.fullmatch(e.get("value", ""))
            if m:
                e["value"] = value(m.group(1))[1]
            expect.append(e)
        out["expect"] = expect
    leftover = PLACEHOLDER.search(out["text"])
    if leftover:
        raise SystemExit(f"{entry['id']}: placeholder left: {leftover.group(0)}")
    return out


def main():
    for name in ["build_positive", "build_honest", "setaside_positive", "setaside_honest"]:
        src = ROOT / "tests" / "templates" / f"{name}.json"
        entries = [json.loads(line) for line in src.read_text().splitlines() if line.strip()]
        filled = [fill(e) for e in entries]
        dst = ROOT / "tests" / f"{name}.json"
        dst.write_text("[\n" + ",\n".join(json.dumps(e, ensure_ascii=False) for e in filled) + "\n]\n")
        print(f"{dst.relative_to(ROOT)}: {len(filled)} entries", file=sys.stderr)


if __name__ == "__main__":
    main()
