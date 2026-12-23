#!/usr/bin/env python3
"""
dice85 -- BIP85 deterministic entropy from physical 6-sided dice.

Pure Python standard library, no third-party dependencies.

Entropy model (dice-to-seed is a local convention of this tool, not part of BIP85):
    Raw entropy    = raw 6-sided dice result string entered by the user (digits 1..6), entropy space 6^N
    Master seed    = SHA256(b"bip85/" + dice_string)          (domain-separated hash)
    Master key     = HMAC-SHA512(key=b"Bitcoin seed", msg=master_seed) -> BIP32 master key + chain code

BIP85 derivation (per spec):
    Child key      = BIP32 fully-hardened derivation along m/83696968'/...
    App entropy    = HMAC-SHA512(key=b"bip-entropy-from-k", msg=child_private_key) -> 64 bytes

Output:
    1. Raw entropy (dice string)
    2. Raw entropy checksum (first 8 hex chars of SHA256 of the raw dice string; path-independent)
    3. Derivation path
    4. Result (BIP39 / WIF / XPRV / HEX / Base64/Base85 password / Dice / RSA-DRNG / Nostr nsec)

Usage:
    python3 main.py
"""
import argparse
import base64
import getpass
import hashlib
import hmac
import math
import os
import warnings

# ======================== Constants ========================
PURPOSE = 83696968                      # ASCII "SEED"
HMAC_KEY = b"bip-entropy-from-k"       # BIP85 HMAC key
SEED_PREFIX = b"bip85/"                # Domain prefix for dice entropy -> master seed
WORDLIST_FILE = "english.txt"


def _wordlist_path():
    here = os.path.join(os.path.dirname(os.path.abspath(__file__)), WORDLIST_FILE)
    if os.path.exists(here):
        return here
    return WORDLIST_FILE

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

# Application number -> (nparams, name, validator, extra_levels, trailing_index)
# nparams: number of app parameter levels validated by validator (immediately after app).
# trailing_index: 1 if a final {index}' level follows params (most apps), 0 if params include the index (Nostr).
# extra_levels: number of optional extra trailing levels allowed (GPG sub-key).
APPS = {
    39:     (2, "BIP39 Mnemonic",   lambda l, w: l in LANG and w in WORD_COUNTS, 0, 1),
    2:      (0, "HD-Seed WIF",      lambda: True, 0, 1),
    32:     (0, "BIP32 XPRV",       lambda: True, 0, 1),
    128169: (1, "Raw HEX Entropy",  lambda n: 16 <= n <= 64, 0, 1),
    707764: (1, "Base64 Password",  lambda n: 20 <= n <= 86, 0, 1),
    707785: (1, "Base85 Password",  lambda n: 10 <= n <= 80, 0, 1),
    89101:  (2, "Dice Rolls",       lambda s, r: 2 <= s <= 2**32 - 1 and 1 <= r <= 2**32 - 1, 0, 1),
    828365: (1, "RSA/GPG DRNG",     lambda b: 512 <= b <= 65536 and b % 8 == 0, 1, 1),  # optional /{sub_key}'
    128002: (2, "Nostr Key (nsec)", lambda identity, acct: identity >= 1 and acct >= 1, 0, 0),  # 0' reserved
}

# Standard BIP85 derivation paths (spec v2.1.1), printed on startup and on 'help'.
PATH_REFERENCE = [
    "  HOW TO USE",
    "    Enter raw 6-sided dice results once (digits 1-6), then a derivation path.",
    "    Dice input and raw dice results are hidden by default; use --show-dice to display them.",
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
    "  CAPABILITIES (standard BIP85 applications, spec v2.1.1)",
    "    App        Name             Path format & parameter constraints",
    "    39'        BIP39 Mnemonic   m/83696968'/39'/{lang}'/{words}'/{index}'",
    "                                lang 0-9 (0=English), words 12/15/18/21/24",
    "    2'         HD-Seed WIF      m/83696968'/2'/{index}'",
    "                                compressed WIF from the first 32 bytes",
    "    32'        BIP32 XPRV       m/83696968'/32'/{index}'",
    "                                BIP85 order: first 32 bytes=chain code, last 32=key",
    "    128169'    Raw HEX Entropy  m/83696968'/128169'/{num_bytes}'/{index}'",
    "                                16 <= num_bytes <= 64",
    "    707764'    Base64 Password  m/83696968'/707764'/{pwd_len}'/{index}'",
    "                                20 <= pwd_len <= 86",
    "    707785'    Base85 Password  m/83696968'/707785'/{pwd_len}'/{index}'",
    "                                10 <= pwd_len <= 80",
    "    89101'     Dice Rolls       m/83696968'/89101'/{sides}'/{rolls}'/{index}'",
    "                                2 <= sides <= 2^32-1, 1 <= rolls <= 2^32-1; 0-indexed",
    "    828365'    RSA/GPG DRNG     m/83696968'/828365'/{key_bits}'/{key_index}'",
    "                                GPG: append /{sub_key}' (0=enc, 1=auth, 2=sig)",
    "    128002'    Nostr Key        m/83696968'/128002'/{identity}'/{account_index}'",
    "                                identity >= 1', account >= 1' (0' reserved); nsec Bech32",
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
    ("m/83696968'/89101'/6'/10'/0'", "10 rolls of a 6-sided die (0-indexed)"),
    ("m/83696968'/828365'/2048'/0'", "DRNG seed for a 2048-bit RSA key"),
    ("m/83696968'/128002'/1'/1'",   "Nostr identity 1, account 1 (nsec)"),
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
    """BIP85 app 32': first 32 bytes = chain code, last 32 bytes = private key."""
    chain = ent[:32]
    k = int.from_bytes(ent[32:], "big")
    if k == 0 or k >= N:
        raise B85Error("Derived private key is invalid (extremely unlikely); try the next index")
    raw = (be32(0x0488ADE4) + b"\x00" + be32(0) + be32(0) +
           chain + b"\x00" + k.to_bytes(32, "big"))
    return b58check(raw)


# ======================== BIP39 ========================
def load_wordlist():
    path = _wordlist_path()
    if not os.path.exists(path):
        raise B85Error(
            f"App 39' (English) requires {WORDLIST_FILE} next to main.py "
            f"(BIP39 English wordlist, 2048 words, one per line)"
        )
    with open(path, encoding="utf-8") as f:
        wl = [w.strip() for w in f if w.strip()]
    if len(wl) != 2048:
        raise B85Error(f"{path} must contain 2048 words, found {len(wl)}")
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
        if not body.isascii() or not body.isdigit():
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

    nparams, name, check, extra, trailing_index = APPS[app]
    base_need = 2 + nparams + trailing_index
    allowed = [base_need + i for i in range(extra + 1)]
    if len(nums) not in allowed:
        tpl = "m/%d'/%d'" % (PURPOSE, app) + "/{param}'" * nparams
        if trailing_index:
            tpl += "/{index}'"
        if extra:
            tpl += " (optionally /{sub_key}' for GPG subkeys)"
        raise B85Error(f"{name} path has invalid length: {tpl} (got {len(nums)} levels)")

    param_vals = nums[2:2 + nparams]
    if not check(*param_vals):
        raise B85Error(f"{name} invalid parameters: {param_vals}; see the BIP85 specification")

    # Reject reserved Nostr indices explicitly per BIP85 v2.1.1.
    if app == 128002:
        identity, acct = param_vals
        if identity == 0 or acct == 0:
            raise B85Error("Nostr identity and account_index must be >= 1' (0' is reserved)")

    # GPG sub_key (if present) is informational for DRNG seeding; validate range only.
    # It is already hardened and < 2^31 by the parser.

    return p, app, name, nums


# ======================== BIP85 derivation ========================
def bip85_derive(k, c, nums):
    for i in nums:
        data = b"\x00" + k.to_bytes(32, "big") + be32(i + 2 ** 31)   # hardened derivation
        I = hmac512(c, data)
        il, ir = I[:32], I[32:]
        il_int = int.from_bytes(il, "big")
        if il_int >= N:
            raise B85Error("Invalid BIP32 child (left HMAC half is out of range); try a different index")
        k = (il_int + k) % N
        if k == 0:
            raise B85Error("Invalid BIP32 child (derived private key is zero); try a different index")
        c = ir
    return hmac512(HMAC_KEY, k.to_bytes(32, "big"))                  # 64 bytes of entropy


# ======================== Application outputs ========================
def _drng_stream(ent):
    """BIP85-DRNG-SHAKE256: deterministic byte stream seeded with 64 bytes of BIP85 entropy."""
    if len(ent) != 64:
        raise B85Error("BIP85-DRNG requires exactly 64 bytes of entropy")
    return hashlib.shake_256(ent)


def dice_rolls(ent, sides, rolls):
    """BIP85 Dice (app 89101'): 0-indexed rolls using BIP85-DRNG-SHAKE256 and rejection sampling."""
    if sides < 2 or rolls < 1:
        raise B85Error("Dice requires sides >= 2 and rolls >= 1")
    bits_per = (sides - 1).bit_length()
    bytes_per = (bits_per + 7) // 8
    # Read from SHAKE256 stream in chunks; keep a cursor.
    drng = _drng_stream(ent)
    # Read a generous block and extend as needed. SHAKE256 supports arbitrary output.
    # We read sequentially by requesting increasing lengths; to stay simple/readable,
    # buffer in chunks.
    pos = 0
    chunk = 256
    buf = drng.digest(chunk)
    out = []
    while len(out) < rolls:
        need = pos + bytes_per
        if need > len(buf):
            chunk = max(chunk * 2, need)
            buf = drng.digest(chunk)
        chunk_bytes = buf[pos:pos + bytes_per]
        pos += bytes_per
        n = int.from_bytes(chunk_bytes, "big")
        # Trim excess high bits (keep the most significant bits_per bits of the read value).
        excess = bytes_per * 8 - bits_per
        if excess:
            n = n >> excess
        if n < sides:
            out.append(n)  # zero-indexed per BIP85 spec
    return out


# ======================== Bech32 (NIP-19 nsec) ========================
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values):
    gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1ffffff) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _bech32_create_checksum(hrp, data):
    values = _bech32_hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ 1
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def _convertbits(data, frombits, tobits, pad=True):
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            raise B85Error("Invalid bech32 data value")
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise B85Error("Invalid bech32 padding")
    return ret


def bech32_encode(hrp, witprog):
    data = _convertbits(witprog, 8, 5)
    combined = data + _bech32_create_checksum(hrp, data)
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in combined)


def nostr_nsec_from_ent(ent):
    key = ent[:32]
    k = int.from_bytes(key, "big")
    if k == 0 or k >= N:
        raise B85Error("Derived Nostr key is invalid (extremely unlikely); try the next account index")
    return bech32_encode("nsec", key)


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
        return ent.hex()      # 64-byte = 512-bit DRNG seed; RSA/GPG keygen should extend via BIP85-DRNG-SHAKE256
    if app == 128002:
        return nostr_nsec_from_ent(ent)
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


def read_dice_input(show_dice):
    prompt = "\n  Dice results > "
    if show_dice:
        return input(prompt)

    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt)
        except getpass.GetPassWarning as e:
            raise B85Error(
                "This terminal cannot hide input; exiting without reading dice. "
                "Restart with --show-dice only if visible input is acceptable"
            ) from e


def main(show_dice=False):
    title("BIP85 · Raw Dice Entropy → SHA256 Master Seed → Deterministic Derivation")
    if show_dice:
        print("  Dice input and raw dice results will be visible (--show-dice).")
    else:
        print("  Dice input and raw dice results are hidden; derived secrets remain visible.")
    print("  Enter dice results once, then derive as many paths as you like in this session.")
    print_path_reference()

    dice = None
    chk = None
    while True:
        if dice is None:
            try:
                raw_dice = read_dice_input(show_dice).strip()
            except (KeyboardInterrupt, EOFError):
                raise
            except B85Error as e:
                print(f"  [Input error] {e}")
                return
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
            # Parameter slice: levels after purpose+app, excluding the trailing index for apps that have one.
            _, _, _, _, trailing_index = APPS[app]
            param_slice = nums[2:-1] if trailing_index else nums[2:]
            result = compute(app, param_slice, ent, nums[2] if app == 39 else None, wl)
        except (B85Error, ValueError) as e:
            print(f"  [Input error] {e}")
            continue

        bits = len(dice) * math.log2(6)
        strength = "" if bits >= 128 else "   ⚠ Below 128 bit: roll at least 50 times for >= 128-bit entropy"

        title("Derivation Result")
        row("1 Raw entropy", dice if show_dice else f"<hidden: {len(dice)} rolls>")
        row("  Entropy space", f"6^{len(dice)} ≈ {bits:.1f} bit{strength}")
        row("2 Checksum", f"{chk}   = SHA256(raw dice string)[0:4]")
        row("3 Derivation path", path)
        print("  " + "─" * (W - 4))
        print(f"  4 {name}")
        if app == 828365:
            print("     DRNG seed (64 bytes hex, BIP85-DRNG-SHAKE256 input):")
            for i in range(0, 64, 32):
                print("     " + " " * (4 if i else 0) + result[i * 2:i * 2 + 64])
            if len(nums) > 4:
                print(f"     GPG sub-key index: {nums[4]}' (0=encryption, 1=authentication, 2=signature)")
            print("     Note: this is the 64-byte seed; full RSA key generation must expand it with BIP85-DRNG-SHAKE256.")
        elif app == 128002:
            print("     " + result)
            print("     (NIP-19 nsec, Bech32-encoded secp256k1 secret key)")
        else:
            print("     " + result)
        print("═" * W)
        print("  Back up: dice string + full derivation path + checksum (all three are required)")
        print("  Next: enter another path to reuse this dice, 'new' for different dice, 'help' for paths\n")


def _self_test():
    """Verify BIP85 application outputs against official BIP85 spec test vectors.

    The vectors use the master root key published in the BIP85 specification.
    This confirms the BIP85 derivation/output layer is correct. It does NOT
    test the dice-to-master-seed convention (which is local to this tool).
    """
    # Minimal BIP32 root parser (test-only) so we don't add extra runtime code paths.
    def _b58decode(s):
        n = 0
        for ch in s:
            n = n * 58 + B58.index(ch)
        pad = len(s) - len(s.lstrip("1"))
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
        return b"\x00" * pad + raw

    def _b58check_decode(s):
        raw = _b58decode(s)
        payload, chk = raw[:-4], raw[-4:]
        if sha256(sha256(payload))[:4] != chk:
            raise B85Error("Bad test vector xprv checksum")
        return payload

    root_xprv = "xprv9s21ZrQH143K2LBWUUQRFXhucrQqBpKdRRxNVq2zBqsx8HVqFk2uYo8kmbaLLHRdqtQpUm98uKfu3vca1LqdGhUtyoFnCNkfmXRyPXLjbKb"
    p = _b58check_decode(root_xprv)
    k = int.from_bytes(p[46:78], "big")
    c = p[13:45]
    wl = load_wordlist()

    def expect(name, got, want):
        if got != want:
            raise B85Error(f"Self-test failed: {name}\n  got:  {got}\n  want: {want}")
        print(f"  OK  {name}")

    # Core BIP85 entropy test cases
    ent = bip85_derive(k, c, [83696968, 0, 0])
    expect("BIP85 entropy tc1", ent.hex(),
           "efecfbccffea313214232d29e71563d941229afb4338c21f9517c41aaa0d16f00b83d2a09ef747e7a64e8e2bd5a14869e693da66ce94ac2da570ab7ee48618f7")
    ent = bip85_derive(k, c, [83696968, 0, 1])
    expect("BIP85 entropy tc2", ent.hex(),
           "70c6e3e8ebee8dc4c0dbba66076819bb8c09672527c4277ca8729532ad711872218f826919f6b67218adde99018a6df9095ab2b58d803b5b93ec9802085a690e")

    # BIP39
    ent = bip85_derive(k, c, [83696968, 39, 0, 12, 0])
    expect("BIP39 12 words", entropy_to_mn(ent[:16], 0, wl),
           "girl mad pet galaxy egg matter matrix prison refuse sense ordinary nose")
    ent = bip85_derive(k, c, [83696968, 39, 0, 18, 0])
    expect("BIP39 18 words", entropy_to_mn(ent[:24], 0, wl),
           "near account window bike charge season chef number sketch tomorrow excuse sniff circle vital hockey outdoor supply token")
    ent = bip85_derive(k, c, [83696968, 39, 0, 24, 0])
    expect("BIP39 24 words", entropy_to_mn(ent[:32], 0, wl),
           "puppy ocean match cereal symbol another shed magic wrap hammer bulb intact gadget divorce twin tonight reason outdoor destroy simple truth cigar social volcano")

    # HD-Seed WIF
    ent = bip85_derive(k, c, [83696968, 2, 0])
    expect("HD-Seed WIF", wif_from_ent(ent),
           "Kzyv4uF39d4Jrw2W7UryTHwZr1zQVNk4dAFyqE6BuMrMh1Za7uhp")

    # XPRV
    ent = bip85_derive(k, c, [83696968, 32, 0])
    expect("XPRV", xprv_from_ent(ent),
           "xprv9s21ZrQH143K2srSbCSg4m4kLvPMzcWydgmKEnMmoZUurYuBuYG46c6P71UGXMzmriLzCCBvKQWBUv3vPB3m1SATMhp3uEjXHJ42jFg7myX")

    # HEX
    ent = bip85_derive(k, c, [83696968, 128169, 64, 0])
    expect("HEX 64 bytes", compute(128169, [64], ent),
           "492db4698cf3b73a5a24998aa3e9d7fa96275d85724a91e71aa2d645442f878555d078fd1f1f67e368976f04137b1f7a0d19232136ca50c44614af72b5582a5c")

    # Passwords
    ent = bip85_derive(k, c, [83696968, 707764, 21, 0])
    expect("Base64 pwd len=21", compute(707764, [21], ent), "dKLoepugzdVJvdL56ogNV")
    ent = bip85_derive(k, c, [83696968, 707785, 12, 0])
    expect("Base85 pwd len=12", compute(707785, [12], ent), "_s`{TW89)i4`")

    # Dice (BIP85-DRNG-SHAKE256, 0-indexed)
    ent = bip85_derive(k, c, [83696968, 89101, 6, 10, 0])
    expect("Dice 6 sides 10 rolls", compute(89101, [6, 10], ent), "1 0 0 2 0 1 5 5 2 4")

    # Nostr
    ent = bip85_derive(k, c, [83696968, 128002, 1, 1])
    expect("Nostr 1/1", compute(128002, [1, 1], ent),
           "nsec1lahtplxlrmu852sxkrtcsn2ftdyx6ra2yy8flq8j8ltyn4hpznfq23uvqz")
    ent = bip85_derive(k, c, [83696968, 128002, 1, 2])
    expect("Nostr 1/2", compute(128002, [1, 2], ent),
           "nsec1j9mzs6yk2g5g76vrezspmdgk6p5h65vcmnuaayqst9l4uv30hfhqje0jyh")
    ent = bip85_derive(k, c, [83696968, 128002, 2, 1])
    expect("Nostr 2/1", compute(128002, [2, 1], ent),
           "nsec1lgh8ss53k87ng7arvfr89ccfpjevac6ts4n3sqekuw4zjrgzw9dsq3uelh")

    print("\nAll BIP85 spec vector checks passed.")


def _parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Derive deterministic BIP85 outputs from physical 6-sided dice."
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="verify the built-in official BIP85 test vectors and exit",
    )
    parser.add_argument(
        "--show-dice",
        action="store_true",
        help="show dice while entering them and print the raw dice string in results",
    )
    parser.add_argument(
        "command",
        nargs="?",
        choices=("self-test", "test"),
        help=argparse.SUPPRESS,
    )
    return parser.parse_args(argv)


if __name__ == "__main__":
    try:
        args = _parse_args()
        if args.self_test or args.command:
            _self_test()
        else:
            main(show_dice=args.show_dice)
    except (KeyboardInterrupt, EOFError):
        print("\nExited.")
