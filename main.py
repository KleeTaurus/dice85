#!/usr/bin/env python3
"""
dice85 -- BIP85 deterministic entropy from physical 6-sided dice.

Pure Python standard library, no third-party dependencies.

Entropy model (dice-to-root-key follows iancoleman/bip39 v0.5.6 "24 Words" hash mode;
this front-end convention is not part of BIP85 itself):
    Raw entropy    = raw 6-sided dice result string entered by the user (digits 1..6), entropy space 6^N
    Clean dice     = dice_string with '6' mapped to '0' (base-6 symbols 0..5)
    Base entropy   = SHA256(clean_dice.encode("ascii"))       -> 32 bytes
    Base mnemonic  = 24-word English BIP39 mnemonic (internal, not displayed by the CLI)
    BIP39 seed     = PBKDF2-HMAC-SHA512(NFKD(base_mnemonic), b"mnemonic", 2048, 64)
    Master key     = HMAC-SHA512(key=b"Bitcoin seed", msg=BIP39 seed) -> BIP32 master key + chain code
    The hash and PBKDF2 make the dice string a fixed-size seed; they do not add entropy.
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
import hashlib
import hmac
import math
import os
import sys
import unicodedata

# ======================== Constants ========================
PURPOSE = 83696968                      # ASCII "SEED"
HMAC_KEY = b"bip-entropy-from-k"       # BIP85 HMAC key
PBKDF2_ROUNDS = 2048                    # BIP39 standard seed iteration count
BIP39_SALT = b"mnemonic"                # BIP39 seed salt prefix (empty passphrase)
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
    ("BIP39 mnemonic (12 words)", "m/83696968'/39'/0'/12'/0'"),
    ("BIP39 mnemonic (24 words)", "m/83696968'/39'/0'/24'/0'"),
    ("Base64 password (20 chars)", "m/83696968'/707764'/20'/0'"),
    ("Base85 password (16 chars)", "m/83696968'/707785'/16'/0'"),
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


def dice_to_base_entropy(dice):
    # iancoleman/bip39's 'dice' entropy type maps 6 -> 0 (base-6 symbols 0..5),
    # and its '24 Words' (hash) mode takes SHA-256 of that ASCII clean string.
    return sha256(dice.replace("6", "0").encode("ascii"))


def dice_to_bip39_mnemonic(dice, wl):
    # Internal standard 24-word BIP39 base mnemonic; deliberately not displayed.
    return entropy_to_mn(dice_to_base_entropy(dice), wl)


def mnemonic_to_seed(mnemonic, passphrase=""):
    # BIP39 seed: NFKD-normalized mnemonic as password, "mnemonic" + passphrase
    # as salt, 2048 PBKDF2-HMAC-SHA512 rounds, 64-byte output.
    m = unicodedata.normalize("NFKD", " ".join(mnemonic.split()))
    salt = BIP39_SALT + unicodedata.normalize("NFKD", passphrase).encode("utf-8")
    return hashlib.pbkdf2_hmac("sha512", m.encode("utf-8"), salt, PBKDF2_ROUNDS, 64)


def master_from_mnemonic(mnemonic, passphrase=""):
    seed = mnemonic_to_seed(mnemonic, passphrase)
    # BIP32 master generation: I = HMAC-SHA512("Bitcoin seed", seed),
    # with IL the private scalar and IR the initial chain code.
    I = hmac512(b"Bitcoin seed", seed)
    k = int.from_bytes(I[:32], "big")
    if k == 0 or k >= N:
        raise B85Error("Invalid master private key")
    return k, I[32:]


def master_from_dice(dice):
    return master_from_mnemonic(dice_to_bip39_mnemonic(dice, load_wordlist()))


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
RULE = "─" * 68


def paint(text, *codes):
    if (
        not sys.stdout.isatty()
        or "NO_COLOR" in os.environ
        or os.environ.get("TERM") == "dumb"
    ):
        return str(text)
    return f"\033[{';'.join(codes)}m{text}\033[0m"


def paint_password(text):
    colors = []
    for char in text:
        if char.isdigit():
            color = ("32", "47")
        elif char.isupper():
            color = ("31", "47")
        elif char.islower():
            color = ("30", "47")
        else:
            color = ("34", "47")
        if colors and colors[-1][0] == color:
            colors[-1] = (color, colors[-1][1] + char)
        else:
            colors.append((color, char))
    return "".join(paint(segment, *color) for color, segment in colors)


def title(text):
    print(f"\n{paint('DICE85', '1', '36')}  {paint(text, '1')}")
    print(paint(RULE, "2"))


def row(label, value, emphasized=False):
    label_text = paint(f"  {label:<20}", "1", "36")
    value_text = paint(str(value), "1", "32") if emphasized else str(value)
    print(f"{label_text} {value_text}")


def print_path_reference():
    title("QUICK GUIDE")
    print(f"  1. Enter {MIN_DICE_ROLLS}+ uninterrupted dice results (digits 1-6).")
    print("     This estimates at least 256 bits if rolls are fair and independent.")
    print("  2. Enter a complete hardened BIP85 path from the list below.")
    print("  Dice and generated secrets are visible in this terminal.")
    print()
    print(f"  {paint('SUPPORTED OUTPUTS', '1')}")
    for label, path in PATH_REFERENCE:
        print(f"    {label:<29} {paint(path, '36')}")
    print()
    print("  All path levels must end in ' or h; change the final index for another output.")
    print("  Password lengths: Base64 20-86; Base85 10-80 characters.")
    print()
    print("  Commands: help = show this guide | new = enter different dice | q = quit")
    print(paint(RULE, "2"))


def print_result(path, name, app, result):
    title("DERIVATION RESULT")
    row("BIP85 path", path, True)
    print(f"  {paint('GENERATED SECRET', '1', '32')}")
    print(f"  {paint(name, '1')}")
    if app == 39:
        print("  Record the words in their numbered order:")
        words = result.split()
        for start in range(0, len(words), 4):
            cells = []
            for offset, word in enumerate(words[start:start + 4], start=start + 1):
                number = paint(f"{offset:>2}.", "1", "36")
                padding = " " * (10 - len(word))
                cells.append(f"{number} {paint(word, '1')}{padding}")
            print(("    " + "  ".join(cells)).rstrip())
    else:
        print(f"    {paint_password(result)}")
    print(paint(RULE, "2"))
    print("  Next: enter another path | new: replace dice | help: show paths | q: quit")


def main():
    title("OFFLINE BIP85 DERIVATION")
    print_path_reference()

    dice = None
    while True:
        if dice is None:
            raw_dice = input(
                f"\n{paint('Dice results', '1', '36')} [digits 1-6, help, q] > "
            )
            command = raw_dice.strip().lower()
            if command in ("q", "quit", "exit"):
                return
            if command in ("help", "?", "h"):
                print_path_reference()
                continue
            try:
                dice = parse_dice(raw_dice)
            except (B85Error, ValueError) as e:
                print(f"  {paint('INPUT ERROR', '1', '31')}  {e}")
                continue
            checksum = sha256(dice.encode("ascii")).hex()[:8]
            bits = len(dice) * math.log2(6)
            print(
                f"\n  {paint('DICE LOADED', '1', '32')}  "
                f"{len(dice)} rolls | ≈{bits:.1f} estimated bits"
            )
            print(f"  {paint('CHECKSUM', '1', '36')}  {paint(checksum, '1', '32')}")

        raw_path = input(
            f"\n{paint('BIP85 path', '1', '36')} [help/new/q] > "
        ).strip()
        if raw_path.lower() in ("q", "quit", "exit"):
            return
        if raw_path.lower() in ("help", "?", "h"):
            print_path_reference()
            continue
        if raw_path.lower() in ("new", "reset", "dice", "d", "r"):
            dice = None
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
            print(f"  {paint('INPUT ERROR', '1', '31')}  {e}")
            continue

        print_result(path, name, app, result)


def _self_test():
    """Verify the dice-to-root-key chain and BIP85 outputs against published vectors."""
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

    # iancoleman/bip39 published test vector: mnemonic -> BIP39 seed -> BIP32 root
    # key. This is also the master key used by the BIP85 specification vectors.
    iancoleman_mnemonic = (
        "install scatter logic circle pencil average fall shoe quantum disease suspect usage"
    )
    expect(
        "iancoleman BIP39 seed -> BIP32 root key",
        master_from_mnemonic(iancoleman_mnemonic),
        (k, c),
    )

    # Synthetic test-only dice vector cross-checked against iancoleman/bip39 v0.5.6
    # (Dice entropy type, 24 Words hash mode, PBKDF2 2048 rounds, empty passphrase).
    # Never use these rolls for real secrets.
    test_dice = "123456" * 16 + "1234"
    expected_base_mnemonic = (
        "spray strong mask pelican kite business fringe cigar erode goat ride tiny "
        "leave daring rural portion bring mad frost mixture peasant conduct concert effort"
    )
    expect(
        "iancoleman dice -> base mnemonic",
        dice_to_bip39_mnemonic(test_dice, wl),
        expected_base_mnemonic,
    )
    expect(
        "iancoleman BIP39 seed",
        mnemonic_to_seed(expected_base_mnemonic).hex(),
        "5a271b916f117895aa2943981bf6931e26418de903a550a5450002b1fc8a11046527"
        "c9e4324c38e9040f27b3dba59259832c67f45b208f7c9e0bf755ee47b38d",
    )

    # BIP39 12/24-word mnemonics (published BIP85 vectors from the same root key)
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

    print("\nAll dice-to-root-key and BIP85 output checks passed.")


def _parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Derive mnemonics and passwords from physical 6-sided dice."
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="verify the dice-to-root-key and BIP85 output test vectors and exit",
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
            main()
    except (KeyboardInterrupt, EOFError):
        print("\nExited.")
