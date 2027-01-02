# Security policy

## Scope and limitations

`dice85` derives repeatable outputs from a user-supplied sequence of physical
six-sided dice rolls. It is not a general-purpose random-number generator and
does not make weak, biased, recorded, or compromised dice results secure.
Use independent fair rolls, preserve their exact order, and keep the sequence
and derived outputs secret.

The dice-to-root-key conversion follows `iancoleman/bip39`'s "24 Words" hash
mode: map dice `6` to `0`, take `SHA256` of the clean ASCII dice string as
24-word BIP39 entropy, derive the BIP39 seed with PBKDF2-HMAC-SHA512 (2048
rounds, empty passphrase), then generate the BIP32 master key. This front-end
convention is not part of BIP85 itself, but uses a standard BIP39 mnemonic and
BIP32 root key so outputs can be cross-checked with other BIP85 tools. The
intermediate 24-word mnemonic is internal and not displayed; the dice sequence
determines all derived secrets.

Current derivation and output paths do not calculate secp256k1 curve points.
The project has not received an independent security audit and does not claim
side-channel resistance. It may be unsuitable where hardware isolation or a
formally reviewed cryptographic implementation is required.

Dice input and the raw dice value are visible in the terminal, as are derived
secrets. The terminal, operating system, or another local process may observe
them. Use an offline, trusted machine for real secrets. The software does not
erase Python objects or process memory after use.

The regression suite includes fixed, synthetic end-to-end dice-to-output
vectors cross-checked with `iancoleman/bip39` JS. The `--self-test` checks the
dice-to-root-key chain against those synthetic vectors and iancoleman's
published BIP39-to-BIP85 test vector, and checks BIP85 derivation against
public vectors from a known BIP32 master key. These detect compatibility and
parity changes, but do not independently establish the security of the
implementation, runtime, or device.

## Reporting a vulnerability

Please do not publish secrets or exploitable details in a public issue. If
private vulnerability reporting is enabled for the GitHub repository, use its
**Report a vulnerability** option. Otherwise, contact the repository
maintainers through a private channel listed on their GitHub profile and
include steps to reproduce, the affected version, and potential impact. Do not
include real dice sequences, mnemonics, private keys, or passwords.

There is no guaranteed response time or security support commitment.
