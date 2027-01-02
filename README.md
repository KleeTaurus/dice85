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

1. The startup quick guide lists the four supported output paths. At
   `Dice results [digits 1-6, help, q] >`, enter one uninterrupted string of
   digits `1`–`6`. Do not include spaces or separators. At least 100 rolls are
   required, providing about 258.5 estimated bits assuming fair, independent
   dice. The dice input is visible in the terminal as you enter it.
2. After loading, the program displays the roll count, estimated bits, and
   8-character checksum. Compare the checksum with your backup record.
3. At `BIP85 path [help/new/q] >`, enter the complete BIP85 path for the output
   you want. The dice stay cached for more outputs during the session.

At either prompt, type `help` to show the guide or `q` to quit. At the path
prompt, type `new` to clear the cached dice and enter different ones. The
checksum is shown once when dice are loaded. Each derived result is headed
`DERIVATION RESULT` and shows its BIP85 path and generated secret; mnemonic
words are numbered in four-column rows. Keep the original dice sequence and
path to reproduce an output.

In terminals that support color, password
characters use a white background and are colored by class: special characters
blue, uppercase letters red, lowercase letters black, and digits green. Colors
are disabled for non-TTY output, `TERM=dumb`, or when `NO_COLOR` is set.

Example (illustrative only; **never use these rolls for real secrets**):

```text
  Dice results [digits 1-6, help, q] > 1364425153614643655116446456155413636611254263426224224262643132641221634431511161236436412523633664
  DICE LOADED  100 rolls | ≈258.5 estimated bits
  CHECKSUM  100ce070
  BIP85 path [help/new/q] > m/83696968'/39'/0'/24'/0'

DICE85  DERIVATION RESULT
  BIP85 path           m/83696968'/39'/0'/24'/0'
  GENERATED SECRET
  BIP39 Mnemonic
  Record the words in their numbered order:
     1. pizza        2. venture      3. differ       4. advice
     5. shoulder     6. figure       7. panel        8. list
     9. over        10. cargo       11. small       12. youth
    13. tissue      14. glide       15. title       16. chuckle
    17. stairs      18. hover       19. unfair      20. feature
    21. bleak       22. rebel       23. plunge      24. focus
  Next: enter another path | new: replace dice | help: show paths | q: quit
```

The dice sequence and corresponding mnemonic are fixed synthetic values shown
to demonstrate the actual CLI output. They are predictable and reproducible;
never use either for real secrets.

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
