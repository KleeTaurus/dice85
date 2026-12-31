# AGENTS.md

Guidance for coding agents working in this repository.

## Project overview

`dice85` is a small, offline, pure-Python (stdlib only, no third-party dependencies) CLI that derives deterministic BIP85 outputs from physical six-sided dice.

- Entry point / implementation: `main.py` (single-file)
- BIP39 wordlist: `english.txt` (English only, 2048 words; SHA-256 pinned in `main.py`)
- Tests: `tests/test_main.py` (`unittest`)
- Docs: `README.md`, `SECURITY.md`, `CONTRIBUTING.md`
- Security audit standard: `docs/SECURITY_AUDIT.md`

## Commands

Run from the repository root:

```bash
# Run the interactive CLI
python3 main.py

# Run the built-in supported-output self-test
python3 main.py --self-test

# Run the regression test suite
python3 -m unittest discover -s tests -v
```

CI (`.github/workflows/tests.yml`) runs the unittest suite and `main.py --self-test` on Python 3.8, 3.11, and 3.15.

## Architecture / behavior notes

- **Input model:** user enters one uninterrupted string of dice rolls (`1`-`6`), minimum 100 rolls (`MIN_DICE_ROLLS`, ~258.5 bits assuming fair/independent dice). Parsing/validation lives in `parse_dice()`.
- **Dice-to-seed convention (project-specific, not BIP85):** `master_seed = SHA256(b"bip85/" + dice_string)`, then BIP32 master key via `HMAC-SHA512(key=b"Bitcoin seed", msg=master_seed)`. Do not describe this as BIP85-standard input.
- **Derivation:** BIP32 hardened derivation along a fully-hardened BIP85 path (`parse_path()` validates), then BIP85 app entropy `HMAC-SHA512(key=b"bip-entropy-from-k", msg=child_private_key)`.
- **Supported outputs only** (see `APPS` / `PATH_REFERENCE`):
  - `m/83696968'/39'/0'/12'/{index}'` — 12-word English BIP39 mnemonic
  - `m/83696968'/39'/0'/24'/{index}'` — 24-word English BIP39 mnemonic
  - `m/83696968'/707764'/{len}'/{index}'` — Base64 password, length 20-86
  - `m/83696968'/707785'/{len}'/{index}'` — Base85 password, length 10-80
- **Wordlist integrity:** `load_wordlist()` resolves `english.txt` relative to `main.py` (not CWD), normalizes CRLF for hash verification, checks the pinned SHA-256, and requires exactly 2048 words.
- **CLI UX:** interactive loop caches loaded dice for multiple derivations; commands `help`, `new`/`reset`, `q`. Colors are TTY-only and disabled by `NO_COLOR` or `TERM=dumb`. Mnemonics print 4 words/row with 1-based numbering; passwords are colorized by character class.

## Change guidelines

- **Keep it dependency-free and Python 3.8+ compatible.** Do not add third-party packages or require a build/install step.
- **Preserve deterministic behavior.** Any change to parsing, seed derivation, path handling, entropy slicing, or output encoding can change user-visible secrets. Do not change deterministic derivation behavior without documenting compatibility impact and updating/adding fixed test vectors.
- **When touching derivation/output logic:** update `EndToEndCompatibilityTests.GOLDEN_VECTORS` (and/or add new fixed vectors) as appropriate, and keep `--self-test` (`_self_test()`) aligned with supported public BIP85 vectors. Note that existing self-test vectors cover BIP85 output derivation, not the dice-to-seed convention.
- **Security-sensitive handling:**
  - Never commit or log real dice sequences, mnemonics, private keys, passwords, or other user secrets (tests, fixtures, issues, PR text, screenshots, sample output).
  - Use only public test vectors or clearly marked synthetic/illustrative values (see existing tests).
  - Do not add persistence, telemetry, or network behavior for secrets/dice input.
  - Be mindful that dice and derived secrets are intentionally shown in the terminal; avoid accidental extra exposure (debug prints, exception messages containing secrets).
- **Error handling:** user-facing validation failures should raise `B85Error` with a clear message; CLI catches `B85Error`/`ValueError` and reprompts.
- **Style:** follow the existing small, explicit, single-file structure and naming. Prefer focused helpers and direct tests over abstractions. No formatter/linter config is checked in; match surrounding code.

## Security audits

- For a requested security audit, cryptographic review, or release-readiness assessment, read and follow [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md).
- Perform a focused review against that standard when changing cryptographic, entropy-processing, secret-handling, or output-generation code. Complete a full source-code audit before each release.
- Write security findings in English. During an audit, report findings without changing code unless the user separately asks for fixes.

## Test expectations

Relevant test coverage in `tests/test_main.py` includes:

- wordlist path resolution / SHA-256 integrity / CRLF acceptance
- dice parsing (min rolls, allowed chars, separators rejected)
- BIP85 path validation (hardened-only, supported apps/params only)
- BIP32/BIP85 derivation error cases (invalid child key)
- fixed dice-to-output compatibility vectors (synthetic, test-only)
- CLI display behavior (checksum shown once, mnemonic numbering/layout, password display)

Before finishing a change, run:

```bash
python3 -m unittest discover -s tests -v
python3 main.py --self-test
```
