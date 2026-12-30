#!/usr/bin/env python3
"""
dice85 -- BIP85 deterministic entropy from physical 6-sided dice.

Pure Python standard library, no third-party dependencies.

Entropy model (dice-to-seed is a local convention of this tool, not part of BIP85):
    Raw entropy    = raw 6-sided dice result string entered by the user (digits 1..6), entropy space 6^N
    Master seed    = SHA256(b"bip85/" + dice_string)          (domain-separated hash)
    Master key     = HMAC-SHA512(key=b"Bitcoin seed", msg=master_seed) -> BIP32 master key + chain code
    The hash makes the variable-length dice string a fixed-size seed; it does not add entropy.
    The entropy estimate assumes every roll is fair and independent.

BIP85 derivation (per spec):
    Child key      = BIP32 fully-hardened derivation along m/83696968'/...
    App entropy    = HMAC-SHA512(key=b"bip-entropy-from-k", msg=child_private_key) -> 64 bytes
    Output entropy is deterministic and cannot contain more information than the original dice.

Output:
    1. Raw entropy (dice string)
    2. Raw entropy checksum (first 8 hex chars of SHA256 of the raw dice string; path-independent)
    3. Derivation path
    4. Result (12/24-word English BIP39 mnemonic or Base64/Base85 password)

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
WORDLIST_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
MIN_DICE_ENTROPY_BITS = 256
MIN_DICE_ROLLS = math.ceil(MIN_DICE_ENTROPY_BITS / math.log2(6))


def _wordlist_path():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), WORDLIST_FILE)

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
B85 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~"

# Application number -> (nparams, name, validator, trailing_index)
# nparams: number of app parameter levels validated by validator (immediately after app).
# trailing_index: 1 if a final {index}' level follows params.
APPS = {
    39:     (2, "BIP39 Mnemonic",   lambda lang, words: lang == 0 and words in (12, 24), 1),
    707764: (1, "Base64 Password",  lambda n: 20 <= n <= 86, 1),
    707785: (1, "Base85 Password",  lambda n: 10 <= n <= 80, 1),
}

# Supported BIP85 derivation paths, printed on startup and on 'help'.
PATH_REFERENCE = [
    "  HOW TO USE",
    f"    Enter at least {MIN_DICE_ROLLS} uninterrupted dice results (digits 1-6 only).",
    "    This provides at least 256 estimated bits assuming fair, independent dice.",
    "    Dice input and raw dice results are hidden by default; use --show-dice to display them.",
    "    Dice entropy stays cached for this session: just enter another path to",
    "    derive more outputs without retyping the dice. At the path prompt:",
    "      Enter a complete hardened BIP85 derivation path from the examples below.",
    "      'new'  -> clear and enter different dice entropy (master entropy)",
    "      'help' -> show this reference again",
    "      'q'    -> quit",
    "",
    "  PATH FORMAT",
    "    Purpose: m/83696968' (\"SEED\"); every level must be hardened (' or h).",
    "    General form: m/83696968'/{app}'/{params}'/{index}'",
    "    Change the final {index}' to get independent outputs from the same dice.",
    "",
    "  SUPPORTED OUTPUTS (the final index is 0 in these examples)",
    "    12-word English BIP39: m/83696968'/39'/0'/12'/0'",
    "    24-word English BIP39: m/83696968'/39'/0'/24'/0'",
    "    20-character Base64 password: m/83696968'/707764'/20'/0'",
    "    20-character Base85 password: m/83696968'/707785'/20'/0'",
    "",
    "  CUSTOM PASSWORD LENGTHS",
    "    707764'    Base64 Password  m/83696968'/707764'/{pwd_len}'/{index}'",
    "                                20 <= pwd_len <= 86",
    "    707785'    Base85 Password  m/83696968'/707785'/{pwd_len}'/{index}'",
    "                                10 <= pwd_len <= 80",
    "",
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


# ======================== BIP39 ========================
def load_wordlist():
    path = _wordlist_path()
    if not os.path.exists(path):
        raise B85Error(
            f"App 39' (English) requires {WORDLIST_FILE} next to main.py "
            f"(BIP39 English wordlist, 2048 words, one per line)"
        )
    with open(path, "rb") as f:
        data = f.read()
    actual_hash = hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()
    if actual_hash != WORDLIST_SHA256:
        raise B85Error(
            f"{path} failed SHA-256 integrity check "
            f"(expected {WORDLIST_SHA256}, got {actual_hash})"
        )
    wl = [w.strip() for w in data.decode("utf-8").splitlines() if w.strip()]
    if len(wl) != 2048:
        raise B85Error(f"{path} must contain 2048 words, found {len(wl)}")
    return wl


def bip39_checksum(ent):
    # BIP39 appends ENT / 32 leading SHA-256 bits as the checksum (CS).
    bits = len(ent) * 8
    return sha256(ent)[0] >> (8 - bits // 32)


def entropy_to_indices(ent):
    cs = bip39_checksum(ent)
    # Split ENT || CS into 11-bit integers; each integer indexes one of 2048 words.
    bits = "".join(f"{b:08b}" for b in ent) + f"{cs:0{len(ent) * 8 // 32}b}"
    return [int(bits[i:i + 11], 2) for i in range(0, len(bits), 11)]


def entropy_to_mn(ent, wl):
    idx = entropy_to_indices(ent)
    return " ".join(wl[i] for i in idx)


# ======================== Dice entropy -> master key ========================
def parse_dice(text):
    if not text:
        raise B85Error("Dice results are empty")
    if any(c not in "123456" for c in text):
        raise B85Error("Dice results must be uninterrupted digits 1-6 with no separators")
    if len(text) < MIN_DICE_ROLLS:
        # log2(6) bits per roll is an estimate, not a guarantee if rolls are biased
        # or correlated; hashing cannot compensate for weak or predictable input.
        bits = MIN_DICE_ROLLS * math.log2(6)
        raise B85Error(
            f"At least {MIN_DICE_ROLLS} dice rolls are required "
            f"(about {bits:.1f} bits assuming fair, independent dice)"
        )
    return text


def master_from_dice(dice):
    # Prefixing separates this local dice-to-seed convention from other uses of SHA-256.
    seed = sha256(SEED_PREFIX + dice.encode("ascii"))
    # BIP32 master generation: I = HMAC-SHA512("Bitcoin seed", seed),
    # with IL the private scalar and IR the initial chain code.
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

    nparams, name, check, trailing_index = APPS[app]
    base_need = 2 + nparams + trailing_index
    if len(nums) != base_need:
        tpl = "m/%d'/%d'" % (PURPOSE, app) + "/{param}'" * nparams
        if trailing_index:
            tpl += "/{index}'"
        raise B85Error(f"{name} path has invalid length: {tpl} (got {len(nums)} levels)")

    param_vals = nums[2:2 + nparams]
    if not check(*param_vals):
        raise B85Error(f"{name} invalid parameters: {param_vals}; see the BIP85 specification")

    return p, app, name, nums


# ======================== BIP85 derivation ========================
def bip85_derive(k, c, nums):
    for i in nums:
        # BIP32 CKDpriv hardened form:
        # data = 0x00 || ser256(parent key) || ser32(index + 2^31).
        # The path parser limits i to 31 bits and requires every level hardened.
        data = b"\x00" + k.to_bytes(32, "big") + be32(i + 2 ** 31)
        I = hmac512(c, data)
        # Split I into IL (tweak) and IR (child chain code), as in BIP32.
        il, ir = I[:32], I[32:]
        il_int = int.from_bytes(il, "big")
        if il_int >= N:
            raise B85Error("Invalid BIP32 child (left HMAC half is out of range); try a different index")
        # BIP32 child private key is (IL + parent key) mod curve order.
        k = (il_int + k) % N
        if k == 0:
            raise B85Error("Invalid BIP32 child (derived private key is zero); try a different index")
        c = ir
    # BIP85 app entropy uses the final child private key serialized to 32 bytes.
    # These 64 bytes are deterministic output, not 512 bits of newly created entropy.
    return hmac512(HMAC_KEY, k.to_bytes(32, "big"))


# ======================== Application outputs ========================
def compute(app, params, ent, wl=None):
    if app == 39:
        # BIP39 accepts 128- or 256-bit entropy here; the rest of the 64-byte
        # BIP85 result is intentionally not folded into the mnemonic.
        nbytes = {12: 16, 24: 32}[params[1]]
        return entropy_to_mn(ent[:nbytes], wl)
    if app == 707764:
        # 64 bytes encode to 88 Base64 characters including two trailing '='.
        # Supported lengths stop at 86, so the returned password contains no padding.
        return base64.b64encode(ent).decode()[:params[0]]
    if app == 707785:
        s = ""
        for i in range(0, 64, 4):
            # Encode each 32-bit big-endian block as exactly five base-85 digits:
            # 85^5 > 2^32, so every possible block fits without carry between blocks.
            n = int.from_bytes(ent[i:i + 4], "big")
            five = []
            for _ in range(5):
                n, r = divmod(n, 85)
                five.append(B85[r])
            s += "".join(reversed(five))
        return s[:params[0]]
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
    title("dice85 · Choose one of four useful BIP85 outputs")
    for line in PATH_REFERENCE:
        print(line)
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
                raw_dice = read_dice_input(show_dice)
            except (KeyboardInterrupt, EOFError):
                raise
            except B85Error as e:
                print(f"  [Input error] {e}")
                return
            command = raw_dice.strip().lower()
            if command in ("q", "quit", "exit"):
                return
            if command in ("help", "?", "h"):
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
            _, _, _, trailing_index = APPS[app]
            param_slice = nums[2:-1] if trailing_index else nums[2:]
            result = compute(app, param_slice, ent, wl)
        except (B85Error, ValueError) as e:
            print(f"  [Input error] {e}")
            continue

        bits = len(dice) * math.log2(6)

        title("Derivation Result")
        row("1 Raw entropy", dice if show_dice else f"<hidden: {len(dice)} rolls>")
        row("  Entropy space", f"6^{len(dice)} ≈ {bits:.1f} bits")
        row("2 Checksum", f"{chk}   = SHA256(raw dice string)[0:4]")
        row("3 Derivation path", path)
        print("  " + "─" * (W - 4))
        print(f"  4 {name}")
        if app == 39:
            for index, word in enumerate(result.split(), start=1):
                print(f"     {index}. {word}")
        else:
            print("     " + result)
        print("═" * W)
        print("  Back up: dice string + full derivation path + checksum (all three are required)")
        print("  Next: enter another full path, 'new' for different dice, or 'help' for path formats\n")


def _self_test():
    """Verify the supported BIP85 outputs against published test vectors."""
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

    def _b58decode(s):
        n = 0
        for ch in s:
            n = n * 58 + alphabet.index(ch)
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

    # BIP39 12/24-word mnemonics
    ent = bip85_derive(k, c, [83696968, 39, 0, 12, 0])
    expect("BIP39 12 words", entropy_to_mn(ent[:16], wl),
           "girl mad pet galaxy egg matter matrix prison refuse sense ordinary nose")
    ent = bip85_derive(k, c, [83696968, 39, 0, 24, 0])
    expect("BIP39 24 words", entropy_to_mn(ent[:32], wl),
           "puppy ocean match cereal symbol another shed magic wrap hammer bulb intact gadget divorce twin tonight reason outdoor destroy simple truth cigar social volcano")

    # Base64/Base85 passwords
    ent = bip85_derive(k, c, [83696968, 707764, 21, 0])
    expect("Base64 password", compute(707764, [21], ent), "dKLoepugzdVJvdL56ogNV")
    ent = bip85_derive(k, c, [83696968, 707785, 12, 0])
    expect("Base85 password", compute(707785, [12], ent), "_s`{TW89)i4`")

    print("\nAll supported BIP85 output checks passed.")


def _parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Derive mnemonics and passwords from physical 6-sided dice."
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="verify the supported BIP85 output test vectors and exit",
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
