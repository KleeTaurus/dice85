# bip85-dice

Turn physical 6-sided dice rolls into deterministic, reusable entropy for all standard [BIP85](https://github.com/bitcoin/bips/blob/master/bip-0085.mediawiki) applications. Pure Python standard library, zero third-party dependencies.

```
Raw dice entropy (1..6 digits)
        │
        ▼  SHA256("bip85/" + dice_string)
Master seed
        │
        ▼  HMAC-SHA512("Bitcoin seed", seed)
BIP32 master key + chain code
        │
        ▼  fully hardened derivation: m/83696968'/{app}'/{params}'/{index}'
Child private key
        │
        ▼  HMAC-SHA512("bip-entropy-from-k", child_key)
64 bytes of deterministic entropy → BIP39 / WIF / XPRV / HEX / passwords / dice / RSA seed / Nostr
```

## Features

- **Physical entropy source**: enter your dice results once (spaces and commas are ignored; only digits `1`–`6` are accepted).
- **Dice checksum**: displays the first 8 hex characters of `SHA256(raw dice string)` so you can detect transcription errors before deriving. The checksum is independent of the derivation path, so it acts as a fingerprint of your master entropy.
- **Session caching**: enter the dice entropy once and derive as many paths as you like without retyping it. Type `new` to switch to different dice entropy.
- **Built-in path guide**: the full standard BIP85 path reference, usage instructions, and examples are printed on startup (or on demand with `help`).
- **English console interface** with all error messages in English.
- **No dependencies**: only Python's standard library; BIP39 English wordlist is included as `english.txt`.

## Files

| File | Purpose |
| --- | --- |
| `bip85.py` | CLI tool implementing the entropy pipeline, BIP32/secp256k1, Base58Check, and all application outputs |
| `english.txt` | BIP39 English wordlist (2048 words, one per line), required for app `39'` |

## Requirements

- Python 3.8 or newer
- `english.txt` in the same directory as `bip85.py` (only needed for BIP39 mnemonic output)

## Quick start

```bash
python3 bip85.py
```

On startup the tool prints the usage guide and the complete table of standard BIP85 derivation paths with examples. Then:

1. At `Dice results >`, type your full dice sequence once, e.g. `6 3 1 5 2 4 ...` (use at least 50 rolls for ≥128 bits of entropy: `6^50 ≈ 129.2 bit`).
2. Check the reported checksum against your backup record.
3. At `Derivation path >`, enter a BIP85 path and get the derived output.
4. Enter another path to reuse the same dice entropy.

**Commands (accepted at either prompt):**

| Command | Action |
| --- | --- |
| `help`, `?`, `h` | Print the full path reference again |
| `new`, `reset`, `dice`, `d`, `r` | Clear cached dice entropy (at the path prompt) and enter new dice |
| `q`, `quit`, `exit` | Quit |

Example session (illustrative dice string only — **never reuse it for real secrets**):

```
  Dice results > 6 3 1 5 2 4 2 6 1 4 5 3 ...   (full roll sequence)
  Dice entropy loaded: <N> rolls, checksum <8 hex chars>
  [Cached dice: <N> rolls, checksum <8 hex chars>; 'new' to change, 'q' to quit]
  Derivation path > m/83696968'/39'/0'/24'/0'
  ...
  Derivation path > m/83696968'/39'/0'/12'/1'
  ...
  Derivation path > q
```

> **Backup rule:** record the complete dice string, the full derivation path, and the checksum. All three are required to reproduce a derived secret.

## Standard BIP85 derivation paths

All levels must be hardened (`'` or `h`); purpose is `83696968'` (`SEED`). Change the final `{index}'` to derive independent outputs from the same dice entropy.

| App | Name | Path format | Constraints |
| --- | --- | --- | --- |
| `39'` | BIP39 Mnemonic | `m/83696968'/39'/{lang}'/{words}'/{index}'` | `lang` 0–9 (0 = English), `words` ∈ {12, 15, 18, 21, 24} |
| `2'` | HD-Seed WIF | `m/83696968'/2'/{index}'` | Compressed WIF from the first 32 bytes |
| `32'` | BIP32 XPRV | `m/83696968'/32'/{index}'` | Depth, parent fingerprint, and child number set to 0 |
| `128169'` | Raw HEX Entropy | `m/83696968'/128169'/{num_bytes}'/{index}'` | `16 <= num_bytes <= 64` |
| `707764'` | Base64 Password | `m/83696968'/707764'/{pwd_len}'/{index}'` | `20 <= pwd_len <= 86` |
| `707785'` | Base85 Password | `m/83696968'/707785'/{pwd_len}'/{index}'` | `10 <= pwd_len <= 80` |
| `89101'` | Dice Rolls | `m/83696968'/89101'/{sides}'/{rolls}'/{index}'` | `2 <= sides <= 2^32-1`, `1 <= rolls <= 2^32-1` |
| `828365'` | RSA / GPG DRNG | `m/83696968'/828365'/{key_bits}'/{key_index}'` | GPG subkeys append `/{sub_key}'` (0 = encryption, 1 = authentication, 2 = signature) |
| `128002'` | Nostr Key | `m/83696968'/128002'/{identity}'/{account_index}'` | `identity >= 1'`, `account_index >= 1'` (`0'` reserved) |

Example paths:

```
m/83696968'/39'/0'/24'/0'        24 English BIP39 words (index 0)
m/83696968'/39'/0'/12'/1'        12 English BIP39 words (index 1)
m/83696968'/2'/0'                HD-Seed WIF
m/83696968'/32'/0'               BIP32 XPRV
m/83696968'/128169'/32'/0'       32 bytes of raw HEX entropy
m/83696968'/707764'/20'/0'       20-character Base64 password
m/83696968'/707785'/20'/0'       20-character Base85 password
m/83696968'/89101'/6'/10'/0'     10 rolls of a 6-sided die
m/83696968'/828365'/2048'/0'     DRNG seed for a 2048-bit RSA key
m/83696968'/128002'/1'/1'        Nostr identity 1, account 1
```

## Verification against BIP85 test vectors

With the same BIP32 root key, the derived entropy and outputs for `39'` (BIP39), `2'` (WIF), `128169'` (HEX), `707764'` (Base64 password), and `707785'` (Base85 password) match the official BIP85 test vectors.

## Known differences from the BIP85 specification

This is a personal dice-entropy tool, not a certified BIP85 implementation. Be aware of the following before using outputs to protect real funds:

1. **Dice → root key**: BIP85 starts from an existing BIP32 root key. This tool derives that root key itself via `HMAC-SHA512("Bitcoin seed", SHA256("bip85/" + dice_string))`. Therefore the same dice rolls will *not* match a BIP39-seed-based BIP85 setup.
2. **`32'` XPRV byte order**: BIP85 specifies the first 32 bytes of entropy as the chain code and the last 32 bytes as the private key; `xprv_from_ent()` currently uses the opposite order, so its XPRV output does not match BIP85 test vectors.
3. **`89101'` Dice Rolls**: outputs 1-indexed faces and reads one byte per roll (so `sides <= 256`); BIP85 specifies 0-indexed values and multi-byte reads for `sides` up to `2^32 - 1`.
4. **`128002'` Nostr**: outputs raw 32-byte hex rather than NIP-19 `nsec` Bech32 encoding, and does not reject reserved account index `0'`.
5. **`828365'` RSA/GPG**: outputs the 64-byte DRNG seed as hex; full RSA key generation should feed a BIP85-DRNG-SHAKE256 stream and fix the GPG creation timestamp to `1231006505`.

Use the tool only after independently verifying any derived secret you intend to fund.

## Security notes

- Dice rolls must be genuinely random and recorded in exact order; order is the entropy.
- Check the dice checksum against your saved record before trusting a derivation; an 8-hex-character checksum is a typo detector, not cryptographic authentication.
- Run on an offline machine when generating real secrets, and never commit your dice entropy or derived secrets to a repository.
- Everything happens locally in memory; no network requests are made.

## License

Add a `LICENSE` file of your choice (e.g. MIT) before publishing.
