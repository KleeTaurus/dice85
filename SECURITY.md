# Security policy

## Scope and limitations

`dice85` derives repeatable outputs from a user-supplied sequence of physical
six-sided dice rolls. It is not a general-purpose random-number generator and
does not make weak, biased, recorded, or compromised dice results secure.
Use independent fair rolls, preserve their exact order, and keep the sequence
and derived outputs secret.

The dice-to-root-key chain follows `iancoleman/bip39`'s "24 Words" hash mode
(see [How it works](README.md#how-it-works)). This front-end convention is not
part of BIP85 itself, but yields a standard BIP39/BIP32 root key so outputs can
be cross-checked with other BIP85 tools. The intermediate 24-word mnemonic is
internal and not displayed; the dice sequence determines all derived secrets.

Current derivation and output paths do not calculate secp256k1 curve points.
The project has not received an independent security audit and does not claim
side-channel resistance. It may be unsuitable where hardware isolation or a
formally reviewed cryptographic implementation is required.

Dice input and the raw dice value are visible in the terminal, as are derived
secrets. The terminal, operating system, or another local process may observe
them. Use an offline, trusted machine for real secrets. The software does not
erase Python objects or process memory after use.

## Reporting a vulnerability

Please do not publish secrets or exploitable details in a public issue. If
private vulnerability reporting is enabled for the GitHub repository, use its
**Report a vulnerability** option. Otherwise, contact the repository
maintainers through a private channel listed on their GitHub profile and
include steps to reproduce, the affected version, and potential impact. Do not
include real dice sequences, mnemonics, private keys, or passwords.

There is no guaranteed response time or security support commitment.
