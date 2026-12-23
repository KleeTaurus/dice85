# Contributing

Contributions that improve correctness, documentation, and usability are
welcome. Keep the application dependency-free and compatible with Python 3.8
and newer unless a change is discussed first. Do not change deterministic
derivation behavior without documenting the compatibility impact and adding
appropriate test vectors.

Before opening a pull request, run:

```bash
python3 -m unittest discover -s tests -v
python3 main.py --self-test
```

Never include real dice sequences, derived mnemonics, private keys, passwords,
or other user secrets in tests, issues, pull requests, screenshots, or logs.
Use only public test vectors and clearly marked illustrative values.
