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
     1. side         2. harsh        3. chronic      4. mother
     5. legend       6. imitate      7. crazy        8. warrior
     9. pluck       10. absent      11. cook        12. kick
    13. ethics      14. vapor       15. valid       16. harbor
    17. ranch       18. festival    19. mad         20. kick
    21. exclude     22. shoulder    23. just        24. elevator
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

The dice-to-root-key chain follows the `24 Words` hash mode of
[iancoleman/bip39](https://github.com/iancoleman/bip39) (Dice entropy type,
PBKDF2 2048 rounds, empty BIP39 passphrase):

```text
clean_dice    = dice_string.replace("6", "0")          # base-6 symbols 0..5
base_entropy  = SHA256(clean_dice.encode("ascii"))     # 32 bytes
base_mnemonic = 24-word English BIP39 mnemonic (internal, not displayed)
seed          = PBKDF2-HMAC-SHA512(NFKD(base_mnemonic), b"mnemonic", 2048, 64)
master_key    = HMAC-SHA512(b"Bitcoin seed", seed)     # BIP32 master key
→ BIP85 hardened derivation along the requested path
```

This front-end convention is **not part of BIP85 itself**, but it produces a
standard BIP32 root key from a standard BIP39 mnemonic, so BIP85 outputs can be
independently reproduced by other BIP85 implementations. The intermediate
24-word mnemonic is deliberately not shown (to keep the dice-centric workflow
unambiguous); it is reproducible via the helpers in `main.py` when needed, and
the backup remains the exact dice sequence plus the derivation path/index.

`english.txt` is the BIP39 English wordlist (2048 words), sourced from the
[MIT-licensed BIP-0039 specification](https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt).
Its SHA-256 digest is pinned in the source and checked before use; a missing or
modified wordlist prevents any derivation.

## Verification

Run the built-in check vectors:

```bash
python3 main.py --self-test
```

Run the regression tests:

```bash
python3 -m unittest discover -s tests -v
```

The `--self-test` checks the dice-to-root-key chain against synthetic vectors
cross-checked with `iancoleman/bip39` JS, checks iancoleman's published
`install scatter ...` BIP39-to-BIP85 root-key vector, and checks the supported
BIP85 outputs against the public vectors in the
[BIP-0085 specification](https://github.com/bitcoin/bips/blob/master/bip-0085.mediawiki).
The regression suite includes fixed, synthetic dice-to-output vectors to detect
accidental changes to deterministic outputs. These predictable fixtures are
test-only and must never be used for real secrets; passing tests do not prove
the security of the implementation, runtime, or device.

### Independent cross-check with iancoleman/bip39

For important outputs, verify with the offline standalone version of
[iancoleman/bip39](https://iancoleman.io/bip39/):

1. Tick **Show entropy details**, enter the exact same dice string, select
   **Dice [1-6]**, **Mnemonic Length = 24 Words**, **PBKDF2 rounds = 2048**,
   and leave the BIP39 passphrase empty.
2. Tick **Show BIP85**, choose **BIP39** / **English** / 12 or 24 words / the
   same index, and compare the child mnemonic with `dice85`.
3. To verify a Base64/Base85 password, choose **Hex** in iancoleman with
   **Bytes = 64** and the same index; its 64-byte entropy is identical to the
   entropy that `dice85` Base64/Base85-encodes.

GitHub Actions runs tests on Python 3.8, 3.11, and 3.15.

## Security notes

- Roll fair, independent dice and preserve the exact order. The program
  requires at least 100 rolls (about 258.5 estimated bits) before deriving any
  output; the entropy estimate depends on the dice being fair and independent.
- The dice sequence determines an internal 24-word BIP39 base mnemonic (not
  displayed) and therefore every derived secret. Protect the dice sequence as
  you would a wallet backup; there is no passphrase layer.
- The checksum detects transcription mistakes; it is not cryptographic
  authentication.
- Dice entry and the raw dice value are visible in the terminal. A compromised
  operating system, terminal, keylogger, or other local observer may also see
  them. Derived secrets are printed in the terminal.
- Use an offline, trusted machine for real secrets. Do not commit dice strings,
  mnemonics, or passwords to git or cloud storage.
- Verify important outputs with another trusted BIP85 implementation when
  possible (see above). This project has not received an independent security
  audit and does not claim side-channel resistance.
- See [SECURITY.md](SECURITY.md) for limitations and reporting guidance.

## License

The project is MIT-licensed; see [`LICENSE`](LICENSE). The bundled BIP39 word
list is sourced from the MIT-licensed BIP-0039 specification (linked above).
