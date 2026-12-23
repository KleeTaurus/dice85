# dice85

Turn physical 6-sided dice rolls into deterministic, reusable entropy for standard [BIP85](https://github.com/bitcoin/bips/blob/master/bip-0085.mediawiki) applications.

Pure Python standard library, **no third-party dependencies**. Designed for offline use.

```
Raw dice entropy (digits 1..6)
        │
        ▼  SHA256("bip85/" + dice_string)           (local convention, not part of BIP85)
Master seed (32 bytes)
        │
        ▼  HMAC-SHA512("Bitcoin seed", seed)
BIP32 master key + chain code
        │
        ▼  fully hardened derivation: m/83696968'/{app}'/{params}'/{index}'
Child private key
        │
        ▼  HMAC-SHA512("bip-entropy-from-k", child_key)
64 bytes of deterministic entropy → BIP39 / WIF / XPRV / HEX / passwords / dice / RSA-DRNG / Nostr nsec
```

## Why

Backing up many secrets is error-prone. Backing up one strong physical entropy source is simpler: roll physical dice once, record the roll string safely, and deterministically derive child secrets as needed with BIP85 paths. The same dice + same path always produces the same result.

## Features

- **Physical entropy source**: enter your dice results once (spaces and commas are ignored; only digits `1`–`6` are accepted).
- **Dice checksum**: displays the first 8 hex characters of `SHA256(raw dice string)` so you can detect transcription errors before deriving. The checksum is independent of the derivation path, so it fingerprints your master dice input.
- **Session caching**: enter dice entropy once and derive as many paths as you like without retyping it. Type `new` to switch to different dice entropy.
- **Built-in path guide**: the full standard BIP85 path reference and examples are printed on startup (or on demand with `help`).
- **Spec-checked BIP85 outputs**: includes a built-in self-test against official BIP85 test vectors.
- **No dependencies**: only Python's standard library. The BIP39 English wordlist is included as `english.txt`.

## Files

| File | Purpose |
| --- | --- |
| `main.py` | CLI tool: dice parsing, BIP32/BIP85 derivation, application outputs, and `--self-test` |
| `english.txt` | BIP39 English wordlist (2048 words), required only for English BIP39 mnemonic output (app `39'`, language `0'`); sourced from [Bitcoin BIPs, BIP-0039](https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt), whose specification is MIT-licensed |
| `LICENSE` | MIT license |
| `tests/test_main.py` | Standard-library regression tests |
| `.github/workflows/tests.yml` | Python compatibility and self-test CI |
| `SECURITY.md` | Security limitations and private reporting guidance |
| `CONTRIBUTING.md` | Local test and contribution guidance |

## Requirements

- Python 3.8+ (uses `hashlib.shake_256` for BIP85-DRNG-SHAKE256 / Dice app)
- `english.txt` in the same directory as `main.py` for BIP39 English mnemonics

## Quick start

```bash
python3 main.py
```

On startup the tool prints the usage guide and the standard BIP85 derivation path reference. Then:

1. At `Dice results >`, type your full dice sequence, e.g. `6 3 1 5 2 4 ...` (use at least 50 rolls for ≥128 bits of entropy: `6^50 ≈ 129.2 bits`).
   Dice input is hidden by default. To make it visible while typing and in the result summary, start with `python3 main.py --show-dice`.
2. Check the reported checksum against your backup record.
3. At `Derivation path >`, enter a BIP85 path and get the derived output.
4. Enter another path to reuse the same dice entropy.

Commands (at either prompt):

| Command | Action |
| --- | --- |
| `help`, `?`, `h` | Print the full path reference again |
| `new`, `reset`, `dice`, `d`, `r` | Clear cached dice entropy and enter new dice (at the path prompt) |
| `q`, `quit`, `exit` | Quit |

Example session (illustrative values only — **never reuse for real secrets**):

```text
  Dice results > 1 2 3 4 5 6 ... (50+ rolls)
  Dice entropy loaded: 50 rolls, checksum a1b2c3d4
  Derivation path > m/83696968'/39'/0'/24'/0'
  ...
  4 BIP39 Mnemonic
     <24 words>
  Derivation path > q
```

## Standard BIP85 derivation paths

All levels must be hardened (`'` or `h`); the purpose is `83696968'` (`SEED`). Change the final index to derive independent outputs from the same dice entropy.

| App | Name | Path format | Constraints / notes |
| --- | --- | --- | --- |
| `39'` | BIP39 Mnemonic | `m/83696968'/39'/{lang}'/{words}'/{index}'` | `lang` 0–9 (0 = English), `words` ∈ {12,15,18,21,24} |
| `2'` | HD-Seed WIF | `m/83696968'/2'/{index}'` | Compressed WIF from first 32 bytes of entropy |
| `32'` | BIP32 XPRV | `m/83696968'/32'/{index}'` | BIP85 order: first 32 bytes = chain code, last 32 bytes = private key; depth/parent/child = 0 |
| `128169'` | Raw HEX Entropy | `m/83696968'/128169'/{num_bytes}'/{index}'` | `16 <= num_bytes <= 64` |
| `707764'` | Base64 Password | `m/83696968'/707764'/{pwd_len}'/{index}'` | `20 <= pwd_len <= 86` |
| `707785'` | Base85 Password | `m/83696968'/707785'/{pwd_len}'/{index}'` | `10 <= pwd_len <= 80` |
| `89101'` | Dice Rolls | `m/83696968'/89101'/{sides}'/{rolls}'/{index}'` | `2 <= sides <= 2^32-1`, `1 <= rolls <= 2^32-1`; 0-indexed; uses BIP85-DRNG-SHAKE256 |
| `828365'` | RSA / GPG DRNG | `m/83696968'/828365'/{key_bits}'/{key_index}'` | Outputs the 64-byte DRNG seed (hex). GPG subkeys: append `/{sub_key}'` (0=encryption, 1=authentication, 2=signature). Full RSA/GPG key generation must expand the seed with BIP85-DRNG-SHAKE256. |
| `128002'` | Nostr Key | `m/83696968'/128002'/{identity}'/{account_index}'` | `identity >= 1'`, `account_index >= 1'` (`0'` reserved per spec); output is NIP-19 `nsec` (Bech32) |

Examples:

```text
m/83696968'/39'/0'/24'/0'        24 English BIP39 words (index 0)
m/83696968'/39'/0'/12'/1'        12 English BIP39 words (index 1)
m/83696968'/2'/0'                HD-Seed WIF
m/83696968'/32'/0'               BIP32 XPRV
m/83696968'/128169'/32'/0'       32 bytes of raw HEX entropy
m/83696968'/707764'/20'/0'       20-character Base64 password
m/83696968'/707785'/20'/0'       20-character Base85 password
m/83696968'/89101'/6'/10'/0'     10 rolls of a 6-sided die (0-indexed)
m/83696968'/828365'/2048'/0'     DRNG seed for a 2048-bit RSA key
m/83696968'/128002'/1'/1'        Nostr identity 1, account 1 (nsec)
```

## Verification

Run the built-in self-test (checks BIP85 derivation and application outputs against published vectors where available):

```bash
python3 main.py --self-test
```

Expected result: all included checks pass. Current application cases cover BIP39 (12/18/24), HD-Seed WIF, XPRV, HEX, Base64/Base85 passwords, Dice (BIP85-DRNG-SHAKE256), and Nostr `nsec`.

Run the local regression suite with:

```bash
python3 -m unittest discover -s tests -v
```

GitHub Actions runs both commands on Python 3.8, 3.11, and 3.15.

The self-test verifies the **BIP85 layer** (given a BIP32 root key). The dice-to-master-seed step is intentionally local to this tool (`SHA256("bip85/" + dice_string)`), so it is not covered by BIP85 test vectors.

## Important notes / limitations

- **Not a standard BIP85 seed input**: BIP85 starts from an existing BIP32 root key. This tool creates that root key from physical dice using a local, explicit convention: `HMAC-SHA512("Bitcoin seed", SHA256("bip85/" + dice_string))`. The same dice rolls will **not** reproduce a BIP39-mnemonic-based BIP85 setup.
- **RSA/GPG output is a DRNG seed, not a key**: for app `828365'` the tool outputs the 64-byte BIP85 entropy as hex. Generating an actual RSA/GPG key requires feeding this seed into BIP85-DRNG-SHAKE256 and following the BIP85 RSA/GPG key-generation rules (including GPG creation timestamp `1231006505`).
- **Nostr output is `nsec`**: the tool outputs a NIP-19 Bech32 `nsec` (not raw hex). Reserved Nostr indices (`0'`) are rejected.
- **Dice app is 0-indexed**: BIP85 dice rolls are in `[0, sides-1]`, matching the spec.

## Security notes

- Use genuine dice rolls and record them in exact order; order is entropy.
- Use at least 50 six-sided rolls for ~129 bits of entropy. The tool warns below 128 bits but does not block you.
- The 8-hex checksum is a transcription/error-detection aid, not cryptographic authentication.
- Dice entry is hidden by default; `--show-dice` disables this protection and displays the raw dice sequence. Derived secrets are always printed so they can be used; protect the terminal and its output.
- Hidden terminal input does not protect against a compromised operating system, terminal, keylogger, screen recording, clipboard, or other local observer. If the terminal cannot disable echo, the program exits without reading dice; restart with `--show-dice` only if visible input is acceptable.
- Run on an offline, trusted machine for real secrets. Do not type secrets into untrusted systems.
- Do not commit dice strings, derived mnemonics, private keys, or passwords to git or cloud storage.
- Verify before funding: run `python3 main.py --self-test`, then independently confirm a derived value with another trusted BIP85 implementation when possible.
- The current derivation and output paths do not perform secp256k1 curve-point calculations; Nostr `nsec` is encoded directly from a validated private scalar. The project has not received an independent security audit and does not claim side-channel resistance. Do not rely on it in high-threat environments or as a substitute for an audited wallet.
- See [SECURITY.md](SECURITY.md) for the threat model, limitations, and responsible vulnerability reporting.

## Backup rule

Record all three:

1. The complete dice string (exact order)
2. The full derivation path
3. The dice checksum

Losing any of these makes recovery harder or impossible.

## License

The project is MIT-licensed; see [`LICENSE`](LICENSE). The bundled BIP39 English wordlist is sourced from the MIT-licensed BIP-0039 specification; see its [source](https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt).
