#!/usr/bin/env python3
"""
BIP85 CLI tool -- pure Python standard library, no third-party dependencies

Entropy model:
    Raw entropy    = raw 6-sided dice result string entered by the user (1..6), entropy space 6^N
    Master seed    = SHA256(b"bip85/" + dice_string)          (domain-separated hash)
    Master key     = HMAC-SHA512(key=b"Bitcoin seed", msg=master_seed) -> BIP32 master key + chain code
    Derived output = HMAC-SHA512(key=b"bip-entropy-from-k", msg=child_private_key) -> 64 bytes entropy

Output:
    1. Raw entropy (dice string)
    2. Raw entropy checksum (first 8 hex chars of SHA256 of the raw dice string; path-independent)
    3. Derivation path
    4. Result (BIP39 / WIF / XPRV / HEX / Password / Dice / RSA-DRNG / Nostr)

Usage:
    python3 bip85.py
"""
import base64
import hashlib
import hmac
import math
import os
import sys

# ======================== Constants ========================
PURPOSE = 83696968                      # ASCII "SEED"
HMAC_KEY = b"bip-entropy-from-k"       # BIP85 HMAC key
SEED_PREFIX = b"bip85/"                # Domain prefix for dice entropy -> master seed
WORDLIST_FILE = "english.txt"

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B85 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~"

LANG = {0: "English", 1: "Japanese", 2: "Korean", 3: "Spanish",
        4: "Chinese (Simplified)", 5: "Chinese (Traditional)",
        6: "French", 7: "Italian", 8: "Czech", 9: "Portuguese"}
WORD_COUNTS = (12, 15, 18, 21, 24)

# Application number -> (number of parameter levels, app name, parameter validator)
APPS = {
    39:     (2, "BIP39 Mnemonic",   lambda l, w: l in LANG and w in WORD_COUNTS),
    2:      (0, "HD-Seed WIF",      lambda: True),
    32:     (0, "BIP32 XPRV",       lambda: True),
    128169: (1, "Raw HEX Entropy",  lambda n: 16 <= n <= 64),
    707764: (1, "Base64 Password",  lambda n: 20 <= n <= 86),
    707785: (1, "Base85 Password",  lambda n: 10 <= n <= 80),
    89101:  (2, "Dice Rolls",       lambda s, r: s >= 2 and r >= 1),
    828365: (1, "RSA/GPG DRNG",     lambda b: 512 <= b <= 65536 and b % 8 == 0),
    128002: (1, "Nostr Key",        lambda i: i >= 1),   # 0' reserved
}

# Standard BIP85 derivation paths (spec v2.1.1), printed on startup and on 'help'.
PATH_REFERENCE = [
    "  HOW TO USE",
    "    Enter raw 6-sided dice results once (digits 1-6), then a derivation path.",
    "    Dice entropy stays cached for this session: just enter another path to",
    "    derive more outputs without retyping the dice. At the path prompt:",
    "      'new'  -> clear and enter different dice entropy (master entropy)",
    "      'help' -> show this reference again",
    "      'q'    -> quit",
    "",
    "  PATH FORMAT",
    "    Purpose: m/83696968' (\"SEED\"); every level must be hardened (' or h).",
    "    General form: m/83696968'/{app}'/{params}'/{index}'",
    "    Change the final {index}' to get independent outputs from the same dice.",
    "",
    "  CAPABILITIES (all standard BIP85 applications)",
    "    App        Name             Path format & parameter constraints",
    "    39'        BIP39 Mnemonic   m/83696968'/39'/{lang}'/{words}'/{index}'",
    "                                lang 0-9 (0=English), words 12/15/18/21/24",
    "    2'         HD-Seed WIF      m/83696968'/2'/{index}'",
    "                                compressed WIF from the first 32 bytes",
    "    32'        BIP32 XPRV       m/83696968'/32'/{index}'",
    "                                xprv; depth, parent fingerprint, child = 0",
    "    128169'    Raw HEX Entropy  m/83696968'/128169'/{num_bytes}'/{index}'",
    "                                16 <= num_bytes <= 64",
    "    707764'    Base64 Password  m/83696968'/707764'/{pwd_len}'/{index}'",
    "                                20 <= pwd_len <= 86",
    "    707785'    Base85 Password  m/83696968'/707785'/{pwd_len}'/{index}'",
    "                                10 <= pwd_len <= 80",
    "    89101'     Dice Rolls       m/83696968'/89101'/{sides}'/{rolls}'/{index}'",
    "                                2 <= sides <= 2^32-1, 1 <= rolls <= 2^32-1",
    "    828365'    RSA/GPG DRNG     m/83696968'/828365'/{key_bits}'/{key_index}'",
    "                                GPG: append /{sub_key}' (0=enc, 1=auth, 2=sig)",
    "    128002'    Nostr Key        m/83696968'/128002'/{identity}'/{account_index}'",
    "                                identity >= 1', account >= 1' (0' reserved)",
    "",
    "  EXAMPLES",
]

PATH_EXAMPLES = [
    ("m/83696968'/39'/0'/24'/0'",   "24 English BIP39 words (index 0)"),
    ("m/83696968'/39'/0'/12'/1'",   "12 English BIP39 words (index 1)"),
    ("m/83696968'/2'/0'",           "HD-Seed WIF (compressed key)"),
    ("m/83696968'/32'/0'",          "BIP32 XPRV"),
    ("m/83696968'/128169'/32'/0'",  "32 bytes of raw HEX entropy"),
    ("m/83696968'/707764'/20'/0'",  "20-character Base64 password"),
    ("m/83696968'/707785'/20'/0'",  "20-character Base85 password"),
    ("m/83696968'/89101'/6'/10'/0'", "10 rolls of a 6-sided die"),
    ("m/83696968'/828365'/2048'/0'", "DRNG seed for a 2048-bit RSA key"),
    ("m/83696968'/128002'/1'/1'",   "Nostr identity 1, account 1"),
]


class B85Error(Exception):
    pass


# ======================== Basic utilities ========================
def sha256(b):
    return hashlib.sha256(b).digest()


def hmac512(key, msg):
    return hmac.new(key, msg, hashlib.sha512).digest()


def be32(n):
    return n.to_bytes(4, "big")


# ======================== secp256k1 (pure Python) ========================
def _inv(a, m=P):
    return pow(a, m - 2, m)


def _ecc_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p == q:
        lam = 3 * x1 * x1 * _inv(2 * y1) % P
    else:
        lam = (y2 - y1) * _inv(x2 - x1) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def _ecc_mul(k, pt=G):
    r = None
    while k:
        if k & 1:
            r = _ecc_add(r, pt)
        pt = _ecc_add(pt, pt)
        k >>= 1
    return r


def _serp(k):
    """Private key integer -> 33-byte compressed public key"""
    x, y = _ecc_mul(k)
    return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")


# ======================== Base58Check ========================
def b58encode(raw):
    n = int.from_bytes(raw, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    for c in raw:                       # preserve leading zero bytes
        if c:
            break
        s = "1" + s
    return s


def b58check(raw):
    return b58encode(raw + sha256(sha256(raw))[:4])


def wif_from_ent(ent):
    return b58check(b"\x80" + ent[:32] + b"\x01")


def xprv_from_ent(ent):
    k = int.from_bytes(ent[:32], "big") % N
    if k == 0:
        raise B85Error("Derived private key is zero (extremely unlikely)")
    raw = (be32(0x0488ADE4) + b"\x00" + be32(0) + be32(0) +
           ent[32:] + b"\x00" + k.to_bytes(32, "big"))
    return b58check(raw)


# ======================== BIP39 ========================
def load_wordlist():
    if not os.path.exists(WORDLIST_FILE):
        raise B85Error(f"App 39' requires {WORDLIST_FILE} (BIP39 English wordlist, 2048 words, one per line)")
    with open(WORDLIST_FILE, encoding="utf-8") as f:
        wl = [w.strip() for w in f if w.strip()]
    if len(wl) != 2048:
        raise B85Error(f"{WORDLIST_FILE} must contain 2048 lines, found {len(wl)}")
    return wl


def bip39_checksum(ent):
    bits = len(ent) * 8
    return sha256(ent)[0] >> (8 - bits // 32)


def entropy_to_indices(ent):
    cs = bip39_checksum(ent)
    bits = "".join(f"{b:08b}" for b in ent) + f"{cs:0{len(ent) * 8 // 32}b}"
    return [int(bits[i:i + 11], 2) for i in range(0, len(bits), 11)]


def entropy_to_mn(ent, lang, wl):
    idx = entropy_to_indices(ent)
    if lang == 0:
        return " ".join(wl[i] for i in idx)
    return (" ".join(map(str, idx)) +
            f"\n     [Indices] Language {lang}={LANG[lang]} requires its own wordlist to restore words; "
            f"only the English wordlist is bundled")


# ======================== Dice entropy -> master key ========================
def parse_dice(text):
    s = text.replace(" ", "").replace("\t", "").replace("\n", "") \
            .replace(",", "").replace("，", "").replace(";", "")
    if not s:
        raise B85Error("Dice results are empty")
    if any(c not in "123456" for c in s):
        raise B85Error("Dice results may only contain digits 1-6 (spaces or commas allowed)")
    return s


def master_from_dice(dice):
    seed = sha256(SEED_PREFIX + dice.encode("ascii"))
    I = hmac512(b"Bitcoin seed", seed)
    k = int.from_bytes(I[:32], "big")
    if k == 0 or k >= N:
        raise B85Error("Invalid master private key")
    return k, I[32:]


# ======================== Derivation path validation ========================
def parse_path(text):
    p = text.strip()
    if not p.startswith("m/"):
        raise B85Error("Path must start with m/ (derive from the master key)")
    parts = p[2:].split("/")
    if any(not x for x in parts):
        raise B85Error("Empty path level (extra /)")

    nums = []
    for x in parts:
        hard = x.endswith("'") or x.endswith("h")
        body = x[:-1] if hard else x
        if not body.isdigit():
            raise B85Error(f"Level '{x}' is not a valid number")
        v = int(body)
        if v >= 2 ** 31:
            raise B85Error(f"Level '{x}' exceeds the hardened index range 0..2147483647")
        if not hard:
            raise B85Error(f"Level '{x}' is not hardened: BIP85 requires every level to end with ' or h")
        nums.append(v)

    if len(nums) < 2:
        raise B85Error("At least the purpose and app levels are required")
    if nums[0] != PURPOSE:
        raise B85Error(f"Purpose must be {PURPOSE}' ('SEED'), got {nums[0]}'")

    app = nums[1]
    if app not in APPS:
        raise B85Error(f"Unknown application {app}'. Available: {', '.join(str(a) + chr(39) for a in APPS)}")

    nparams, name, check = APPS[app]
    need = 2 + nparams + 1
    if len(nums) != need:
        tpl = "m/%d'/%d'" % (PURPOSE, app) + "/{param}'" * nparams + "/{index}'"
        raise B85Error(f"{name} path must have exactly {need} levels: {tpl} (got {len(nums)})")
    if not check(*nums[2:2 + nparams]):
        raise B85Error(f"{name} invalid parameters: {nums[2:2 + nparams]}; see the BIP85 specification")

    return p, app, name, nums


# ======================== BIP85 derivation ========================
def bip85_derive(k, c, nums):
    for i in nums:
        data = b"\x00" + k.to_bytes(32, "big") + be32(i + 2 ** 31)   # hardened derivation
        I = hmac512(c, data)
        il, ir = I[:32], I[32:]
        k = (int.from_bytes(il, "big") + int.from_bytes(data[1:33], "big")) % N
        c = ir
    return hmac512(HMAC_KEY, k.to_bytes(32, "big"))                  # 64 bytes of entropy


# ======================== Application outputs ========================
def dice_rolls(ent, sides, rolls):
    """DRNG: start from 64 bytes of entropy; extend with SHA256(counter||last output) as needed; rejection sampling"""
    bits_per = (sides - 1).bit_length()
    stream = bytearray(ent)
    counter = 0
    i = 0
    out = []
    while len(out) < rolls:
        while i + 1 > len(stream):
            counter += 1
            stream += sha256(be32(counter) + bytes(stream[-32:]))
        v = stream[i] >> (8 - bits_per)
        i += 1
        if v < sides:
            out.append(v + 1)                       # display as die faces 1..sides
    return out


def compute(app, params, ent, lang=None, wl=None):
    if app == 39:
        nbytes = {12: 16, 15: 20, 18: 24, 21: 28, 24: 32}[params[1]]
        return entropy_to_mn(ent[:nbytes], params[0], wl)
    if app == 2:
        return wif_from_ent(ent)
    if app == 32:
        return xprv_from_ent(ent)
    if app == 128169:
        return ent[:params[0]].hex()
    if app == 707764:
        return base64.b64encode(ent).decode()[:params[0]]   # 64B -> 88 chars, no padding needed
    if app == 707785:
        s = ""
        for i in range(0, 64, 4):
            n = int.from_bytes(ent[i:i + 4], "big")
            five = []
            for _ in range(5):
                n, r = divmod(n, 85)
                five.append(B85[r])
            s += "".join(reversed(five))
        return s[:params[0]]
    if app == 89101:
        return " ".join(map(str, dice_rolls(ent, params[0], params[1])))
    if app == 828365:
        return ent.hex()      # 64-byte = 512-bit DRNG seed; RSA library extends the stream if needed
    if app == 128002:
        return ent[:32].hex()
    raise B85Error("Application not implemented")


# ======================== Console ========================
W = 80


def title(t):
    print("\n" + "═" * W)
    print("  " + t)
    print("═" * W)


def row(k, v):
    print(f"  {k:<18}: {v}")


def print_path_reference():
    title("Standard BIP85 Derivation Paths · Usage, Capabilities & Examples")
    for line in PATH_REFERENCE:
        print(line)
    for path, desc in PATH_EXAMPLES:
        print(f"    {path:<30}{desc}")
    print("═" * W)


def main():
    title("BIP85 · Raw Dice Entropy → SHA256 Master Seed → Deterministic Derivation")
    print("  Enter dice results once, then derive as many paths as you like in this session.")
    print_path_reference()

    dice = None
    chk = None
    while True:
        if dice is None:
            try:
                raw_dice = input("\n  Dice results > ").strip()
            except (KeyboardInterrupt, EOFError):
                raise
            if raw_dice.lower() in ("q", "quit", "exit"):
                return
            if raw_dice.lower() in ("help", "?", "h"):
                print_path_reference()
                continue
            try:
                dice = parse_dice(raw_dice)
            except (B85Error, ValueError) as e:
                print(f"  [Input error] {e}")
                continue
            chk = sha256(dice.encode("ascii")).hex()[:8]
            print(f"  Dice entropy loaded: {len(dice)} rolls, checksum {chk}")

        try:
            print(f"  [Cached dice: {len(dice)} rolls, checksum {chk}; 'new' to change, 'q' to quit]")
            raw_path = input("  Derivation path > ").strip()
        except (KeyboardInterrupt, EOFError):
            raise
        if raw_path.lower() in ("q", "quit", "exit"):
            return
        if raw_path.lower() in ("help", "?", "h"):
            print_path_reference()
            continue
        if raw_path.lower() in ("new", "reset", "dice", "d", "r"):
            dice = None
            chk = None
            print("  Dice entropy cleared. Enter new dice results.")
            continue
        if not raw_path:
            print("  [Input error] Derivation path is empty")
            continue

        try:
            path, app, name, nums = parse_path(raw_path)
            k, c = master_from_dice(dice)
            ent = bip85_derive(k, c, nums)
            wl = load_wordlist() if (app == 39 and nums[2] == 0) else None
            result = compute(app, nums[2:-1], ent, nums[2] if app == 39 else None, wl)
        except (B85Error, ValueError) as e:
            print(f"  [Input error] {e}")
            continue

        bits = len(dice) * math.log2(6)
        strength = "" if bits >= 128 else "   ⚠ Below 128 bit: roll at least N>=50 times"

        title("Derivation Result")
        row("1 Raw entropy", dice)
        row("  Entropy space", f"6^{len(dice)} ≈ {bits:.1f} bit{strength}")
        row("2 Checksum", f"{chk}   = SHA256(raw dice string)[0:4]")
        row("3 Derivation path", path)
        print("  " + "─" * (W - 4))
        print(f"  4 {name}")
        if app == 828365:
            print("     DRNG seed (64 bytes hex):")
            for i in range(0, 64, 32):
                print("     " + " " * (4 if i else 0) + result[i * 2:i * 2 + 64])
        else:
            print("     " + result)
        print("═" * W)
        print("  Back up: dice string + full derivation path + checksum (all three are required)")
        print("  Next: enter another path to reuse this dice, 'new' for different dice, 'help' for paths\n")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nExited.")
