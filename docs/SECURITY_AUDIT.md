# Security Audit Standard

## Purpose

Use this standard for AI-assisted security reviews of `dice85`, especially before a release. The audit evaluates the security and correctness of the project's own code implementation. It does not certify the operating environment or the quality of a user's physical entropy source.

## When to audit

- Read this document before any requested security audit, cryptographic review, or release-readiness assessment.
- Perform a focused review when a change touches dice parsing or entropy processing, seed generation, BIP32/BIP85 derivation, BIP39 or password generation, path validation, or handling of secrets.
- Perform a full review of the current source tree before each release. Do not treat an earlier audit as covering later changes.

An audit is review and reporting work. Do not modify code during an audit unless the user separately asks for fixes.

## Scope

### In scope

Review the implementation from the dice string accepted by the program through each supported output. Assess:

- Input parsing, validation, character encoding, length checks, and any entropy estimates or security claims made by the code.
- The iancoleman-aligned dice-to-root-key conversion: `6`→`0` normalization, SHA-256, internal 24-word BIP39 mnemonic, PBKDF2-HMAC-SHA512 seed derivation, and BIP32 master-key generation.
- BIP32 master-key generation and child derivation, hardened path parsing, index boundaries, and invalid-key handling.
- BIP85 application entropy derivation and conformance to the supported BIP85 paths.
- BIP39 entropy sizing, checksum construction, wordlist integrity (including its effect on all outputs via the internal base mnemonic), and mnemonic encoding.
- Base64 and Base85 encoding, truncation, parameter validation, output bias, and effective output entropy.
- Error handling and any code behavior that stores, logs, transmits, or unintentionally exposes dice or derived secrets.
- Deterministic compatibility, regression risks, and behavior that could produce incorrect or weaker outputs than the implementation claims.

Consider the full path from input to output when reviewing a change; do not stop at the changed line if correctness or security depends on its callers or callees.

### Out of scope

Do not assess or claim to verify:

- Whether physical dice are fair, independent, or rolled correctly.
- Whether a user's input actually contains the assumed amount of randomness.
- The operating system, hardware, runtime environment, terminal, or external observers.
- User procedures for protecting or backing up secrets.

These exclusions do not permit unsupported assurances. Treat input quality as an explicit assumption, not a fact established by the program. Verify the code's own parsing, entropy calculations, transformations, and statements about the minimum input. A minimum roll count alone does not prove that the input is unpredictable. Code that itself persists, transmits, logs, or unnecessarily exposes secrets remains in scope.

## Review method

1. Establish the current implementation, supported outputs, documented assumptions, and the exact code or release being reviewed.
2. Trace the relevant data flow from parsed input through the internal base mnemonic and seed derivation to the final output.
3. Check each standard-based implementation against the applicable primary specification and public test vectors:
   - [BIP32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki)
   - [BIP39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)
   - [BIP85](https://github.com/bitcoin/bips/blob/master/bip-0085.mediawiki)
   - For the front-end dice-to-root-key chain, [iancoleman/bip39](https://github.com/iancoleman/bip39) v0.5.6 "24 Words" hash mode (Dice entropy type, `6`→`0`, PBKDF2 2048 rounds, empty BIP39 passphrase).
4. Keep front-end conventions distinct from standards. The dice-to-root-key chain follows `iancoleman/bip39`, not a custom `dice85` scheme, but it is still not a BIP85 input method; verify parity with iancoleman's implementation as well as the BIP specifications.
5. Analyze information loss, bounds, truncation, and effective entropy from the actual transformations. Do not equate output character count with security strength, and do not claim that hashing or deterministic derivation creates entropy.
6. Run relevant focused tests, then the repository's regression suite and `python3 main.py --self-test` when practical. Explain what each test establishes and what it does not. The self-test checks the dice-to-root-key chain and supported BIP85 outputs against synthetic and published vectors; passing tests do not establish security.
7. Treat fixed end-to-end vectors as compatibility and parity evidence, not independent proof that the dice-to-root-key conversion is secure or that the cryptographic implementation is defect-free.
8. Use only public vectors and synthetic values. Never reproduce real user dice, mnemonics, keys, or passwords in findings, examples, logs, or reports.

## Scheme-level security rationale

Assess scheme design separately from implementation correctness and out-of-scope assumptions. The following is the project's intended security model, not a pre-approved audit result:

- With 100 fair, independent six-sided rolls, the input has an estimated 258.5 bits of entropy. SHA-256 of the cleaned dice string produces a 256-bit digest that becomes a standard 24-word BIP39 mnemonic; PBKDF2-HMAC-SHA512 (2048 rounds, empty passphrase) stretches that mnemonic into a 64-byte BIP39 seed. Neither step adds entropy.
- BIP32 and BIP85 provide the deterministic derivation structure after that iancoleman-aligned dice-to-root-key step. Their use is based on the usual assumptions about the security of the specified algorithms and their cryptographic primitives.
- A 24-word BIP39 mnemonic represents 256 bits of input entropy; a 12-word mnemonic represents 128 bits. Password security depends on the selected length and actual encoding/truncation, and must not be inferred from the 64-byte BIP85 result alone.

Under the stated input and primitive assumptions, this is a conventional, reasonable design model. An auditor may conclude that the scheme is suitable for its intended use when the evidence supports that conclusion and the implementation review finds no blocking issue. This conditional assessment is not a proof of absolute security and does not establish that the code correctly implements the design.

Comparisons with other established dice-to-root-key workflows may help explain the design rationale, but do not by themselves prove equivalence or security. In particular, mapping `6`→`0` before SHA-256 is an input convention inherited from `iancoleman/bip39`'s base-6 normalization, not a security improvement over hashing the raw dice string (as in Coldcard's `docs/rolls.py`): under uniform dice both are equally strong, but they produce different outputs. Compare the actual transformations and assumptions, and avoid claims that a hypothetical flaw must affect both systems identically.

## Assessing and communicating conclusions

- Separate the **scheme assessment** (whether the design is reasonable under stated assumptions), the **implementation assessment** (whether the code correctly and safely realizes it), and **out-of-scope assumptions** (such as actual physical entropy quality and the runtime environment).
- Do not treat the absence of a formal end-to-end proof, or the possibility of unknown future vulnerabilities, as a finding by itself or as sufficient reason to reject the design. Identify a concrete flaw, violated assumption, or material evidence gap.
- Do not minimize substantiated defects because the scheme uses established standards. A sound design can still be implemented incorrectly.
- When evidence supports it, state plainly that the scheme is reasonably secure and suitable for the intended use under the stated assumptions. Qualify that conclusion with the scope, output strength, and any unresolved conditions; do not replace it with generic disclaimers.
- Explain the security boundary in user-understandable terms: what the design provides, what it assumes, what the review verified, and what it did not assess.

## Findings

Report every substantiated implementation error, security weakness, or behavior that contradicts a security claim. Do not omit a real issue because it is outside the changed lines. Do not invent issues to make the review appear comprehensive; distinguish confirmed findings from questions that need more evidence.

Write **all security findings in English**, including their titles, technical explanations, impacts, evidence, and recommendations. The rest of the report may follow the user's language.

For each finding, include:

- **Severity:** Critical, High, Medium, Low, or Informational.
- **Location:** file and line(s), or the relevant symbol when line numbers are unavailable.
- **Condition:** the inputs, state, or circumstances needed for the issue to occur.
- **Cause:** the concrete implementation or mathematical error.
- **Impact:** how the issue can affect output correctness, confidentiality, integrity, or security strength.
- **Evidence:** a reproducible test, specification mismatch, code trace, or mathematical argument.
- **Recommendation:** a specific remediation or validation step.

Use severity to communicate demonstrated impact, not speculation. If evidence is insufficient to confirm a suspected issue, label it as an open question and state what evidence is missing rather than presenting it as a confirmed vulnerability.

## Report and release conclusion

Every audit report should state:

- The reviewed revision or change and the scope of the review.
- A scheme assessment: reasonable under stated assumptions, a substantiated design concern identified, or not assessed.
- An implementation assessment: no findings identified in scope, findings present, or review incomplete.
- Findings in the English format above, ordered by severity.
- Tests and specifications consulted, plus what they validate and do not validate.
- Assumptions, exclusions, and any code paths not independently verified.
- A practical release recommendation: suitable for the intended use under stated assumptions, suitable after specified conditions are met, not recommended, or inconclusive.

Do not claim that the project is absolutely secure, vulnerability-free, or proven safe for production. At the same time, do not imply that lack of absolute proof makes the project unusable. A conditional suitability recommendation is appropriate when supported by the review evidence and explicit assumptions. “No findings identified in the reviewed scope” means only that the review did not identify a substantiated issue in the examined code under those assumptions; it is not proof that no issue exists.

Do not recommend release with unresolved Critical or High findings. Document the disposition of Medium findings and any material review gaps explicitly. Test success alone is not a security clearance, but passing relevant tests and standards checks are valid evidence when described within their limits.
