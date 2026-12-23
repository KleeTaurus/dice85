# Security policy

## Scope and limitations

`dice85` derives repeatable outputs from a user-supplied sequence of physical
six-sided dice rolls. It is not a general-purpose random-number generator and
does not make weak, biased, recorded, or compromised dice results secure.
Use independent fair rolls, preserve their exact order, and keep the sequence
and derived outputs secret.

The dice-to-master-seed conversion is a project-specific convention, not a
BIP85 standard input method. Current derivation and output paths do not
calculate secp256k1 curve points: BIP85 derives hardened private scalars, and
Nostr `nsec` output encodes a validated private scalar directly. The project
has not received an independent security audit and does not claim
side-channel resistance. It may be unsuitable where hardware isolation or a
formally reviewed cryptographic implementation is required.

Dice entry is hidden by default, but the terminal, operating system, or another
local process may still observe input. Derived secrets are printed in the
terminal. `--show-dice` intentionally makes the dice sequence visible in both
input and output. If the terminal cannot disable echo, the CLI exits without
reading dice; restart with `--show-dice` only if visible input is acceptable.
The software does not erase Python objects or process memory after use.

Test vectors verify BIP85 derivation behavior; they do not prove the security of
the dice-to-seed convention, implementation, runtime, or device.

## Reporting a vulnerability

Please do not publish secrets or exploitable details in a public issue. If
private vulnerability reporting is enabled for the GitHub repository, use its
**Report a vulnerability** option. Otherwise, contact the repository
maintainers through a private channel listed on their GitHub profile and
include steps to reproduce, the affected version, and potential impact. Do not
include real dice sequences, mnemonics, private keys, or passwords.

There is no guaranteed response time or security support commitment.
