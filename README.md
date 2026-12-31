# dice85

Generate repeatable BIP85 mnemonics and passwords from physical six-sided dice.
The program is pure Python, has no third-party dependencies, and is designed
for offline use.

## What it makes

Enter dice once, then choose one of four outputs:

1. 12-word English BIP39 mnemonic
2. 24-word English BIP39 mnemonic
3. 20-character Base64 password
4. 16-character Base85 password

Enter the complete BIP85 derivation path for the output you want. The examples
below use index `0`; use a different final index for an independent output
from the same dice. You can also choose a different password length in the path.

## Quick start

```bash
python3 main.py
```

1. At `Dice results >`, enter one uninterrupted string of digits `1`–`6`.
   Do not include spaces or separators. At least 100 rolls are required,
   providing about 258.5 estimated bits assuming fair, independent dice.
   The dice input and raw value are visible in the terminal.
2. Compare the displayed 8-character checksum with your backup record.
3. At `Derivation path >`, enter the complete BIP85 path for the output you
   want. The dice stay cached for more outputs during the session.

Type `help` to show the paths again, `new` to enter different dice, or `q` to
quit. The checksum is shown once when dice are loaded. Each derived result
shows its BIP85 path and generated secret; keep the original dice sequence and
path to reproduce it. In terminals that support color, password characters use
a white background and are colored by class: special characters blue,
uppercase letters red, lowercase letters black, and digits green. Colors are
disabled for non-TTY output, `TERM=dumb`, or when `NO_COLOR` is set.

Example (illustrative only; **never use these rolls for real secrets**):

```text
  Dice results > <one continuous string of 100+ digits from 1 through 6>
  Dice entropy loaded: 100 rolls, checksum a1b2c3d4
  Derivation path > m/83696968'/39'/0'/24'/0'
  ...
  3 Derivation path  : m/83696968'/39'/0'/24'/0'
  4 BIP39 Mnemonic
     1. <word>
     2. <word>
     ...
     24. <word>
```

Mnemonic words are printed four per line in fixed-width columns, with positions
numbered from 1 to make copying and checking their order easier.

## BIP85 paths

The purpose is `83696968'` (`SEED`); every level must be hardened with `'` or
`h`. The program only supports the four output types listed above.

| Output | Path | Constraints |
| --- | --- | --- |
| 12-word English mnemonic | `m/83696968'/39'/0'/12'/{index}'` | English only |
| 24-word English mnemonic | `m/83696968'/39'/0'/24'/{index}'` | English only |
| Base64 password | `m/83696968'/707764'/{length}'/{index}'` | 20–86 characters |
| Base85 password | `m/83696968'/707785'/{length}'/{index}'` | 10–80 characters |

For example, `m/83696968'/707764'/32'/1'` derives a 32-character Base64
password at index 1. The index is part of the backup information and should
remain the same when restoring an output.

## How it works

The dice string is mapped to a master seed using this project-specific
convention:

```text
SHA256("bip85/" + dice_string)
```

That seed is used as the BIP32 master seed, then BIP85 derives the requested
output. This dice-to-seed convention is **not part of BIP85** and is not
compatible with a BIP85 setup based on a BIP39 mnemonic.

`english.txt` is the BIP39 English wordlist (2048 words), sourced from the
[MIT-licensed BIP-0039 specification](https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt).
Its SHA-256 digest is pinned in the source and checked before use; a missing or
modified wordlist prevents mnemonic generation.

## Verification

Run the supported-output test vectors:

```bash
python3 main.py --self-test
```

Run the regression tests:

```bash
python3 -m unittest discover -s tests -v
```

The tests include fixed, synthetic dice-to-output vectors to detect accidental
changes to deterministic outputs. These predictable fixtures are test-only and
must never be used for real secrets. The end-to-end regression vectors cover
the dice-to-output convention for compatibility, but are not an independent
correctness or security validation of that convention. The `--self-test` uses
public BIP85 vectors to check the BIP85 derivation layer; it starts from a
known BIP32 master key and does not check the dice-to-seed conversion.
The published vectors and application examples are in the
[BIP-0085 specification](https://github.com/bitcoin/bips/blob/master/bip-0085.mediawiki).

GitHub Actions runs tests on Python 3.8, 3.11, and 3.15.

## Security notes

- Roll fair, independent dice and preserve the exact order. The program
  requires at least 100 rolls (about 258.5 estimated bits) before deriving any
  output; the entropy estimate depends on the dice being fair and independent.
- The checksum detects transcription mistakes; it is not cryptographic
  authentication.
- Dice entry and the raw dice value are visible in the terminal. A compromised
  operating system, terminal, keylogger, or other local observer may also see
  them. Derived secrets are printed in the terminal.
- Use an offline, trusted machine for real secrets. Do not commit dice strings,
  mnemonics, or passwords to git or cloud storage.
- Verify important outputs with another trusted BIP85 implementation when
  possible. This project has not received an independent security audit and
  does not claim side-channel resistance.
- See [SECURITY.md](SECURITY.md) for limitations and reporting guidance.

## License

The project is MIT-licensed; see [`LICENSE`](LICENSE). The bundled BIP39 word
list is sourced from the MIT-licensed BIP-0039 specification (linked above).
