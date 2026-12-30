import contextlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import main


class WordlistIntegrityTests(unittest.TestCase):
    def test_load_wordlist_rejects_modified_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / main.WORDLIST_FILE
            path.write_text("modified\n" * 2048, encoding="utf-8")
            with mock.patch.object(main, "_wordlist_path", return_value=str(path)):
                with self.assertRaisesRegex(main.B85Error, "SHA-256 integrity check"):
                    main.load_wordlist()

    def test_wordlist_path_is_relative_to_script_without_cwd_fallback(self):
        with mock.patch.object(main, "__file__", "/tmp/dice85/main.py"):
            self.assertEqual(
                main._wordlist_path(),
                os.path.join("/tmp/dice85", main.WORDLIST_FILE),
            )

    def test_load_wordlist_accepts_crlf_line_endings(self):
        source = Path(main._wordlist_path()).read_bytes()
        crlf_wordlist = source.replace(b"\n", b"\r\n")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / main.WORDLIST_FILE
            path.write_bytes(crlf_wordlist)
            with mock.patch.object(main, "_wordlist_path", return_value=str(path)):
                self.assertEqual(len(main.load_wordlist()), 2048)


class DiceParsingTests(unittest.TestCase):
    def test_parse_dice_requires_at_least_256_bits_of_estimated_entropy(self):
        self.assertEqual(main.MIN_DICE_ROLLS, 100)
        self.assertEqual(
            main.parse_dice("1" * main.MIN_DICE_ROLLS),
            "1" * main.MIN_DICE_ROLLS,
        )
        with self.assertRaisesRegex(main.B85Error, "At least 100 dice rolls"):
            main.parse_dice("1" * (main.MIN_DICE_ROLLS - 1))

    def test_parse_dice_rejects_separators_and_out_of_range_values(self):
        for value in ("", "1 2", "1,2", "1\t2", "1\n2", "1，2", "1;2",
                      "0", "7", "1230", "1237"):
            with self.subTest(value=value), self.assertRaises(main.B85Error):
                main.parse_dice(value)


class PathValidationTests(unittest.TestCase):
    def test_parse_path_accepts_valid_hardened_path(self):
        parsed = main.parse_path("m/83696968'/707764'/20'/0'")
        self.assertEqual(parsed[1], 707764)
        self.assertEqual(parsed[3], [83696968, 707764, 20, 0])

    def test_parse_path_rejects_non_ascii_digits(self):
        with self.assertRaisesRegex(main.B85Error, "not a valid number"):
            main.parse_path("m/83696968'/39'/０'/24'/0'")

    def test_parse_path_rejects_unhardened_levels(self):
        with self.assertRaisesRegex(main.B85Error, "not hardened"):
            main.parse_path("m/83696968/39'/0'/12'/0'")

    def test_parse_path_accepts_only_supported_mnemonic_sizes(self):
        for path in (
            "m/83696968'/39'/0'/15'/0'",
            "m/83696968'/39'/1'/12'/0'",
        ):
            with self.subTest(path=path), self.assertRaises(main.B85Error):
                main.parse_path(path)

    def test_parse_path_rejects_removed_applications(self):
        with self.assertRaisesRegex(main.B85Error, "Unknown application"):
            main.parse_path("m/83696968'/2'/0'")


class DerivationValidationTests(unittest.TestCase):
    def test_bip85_rejects_out_of_range_left_hmac_half(self):
        digest = main.N.to_bytes(32, "big") + bytes(32)
        with mock.patch.object(main, "hmac512", return_value=digest):
            with self.assertRaisesRegex(main.B85Error, "out of range"):
                main.bip85_derive(1, bytes(32), [0])

    def test_bip85_rejects_zero_child_key(self):
        digest = (main.N - 1).to_bytes(32, "big") + bytes(32)
        with mock.patch.object(main, "hmac512", return_value=digest):
            with self.assertRaisesRegex(main.B85Error, "private key is zero"):
                main.bip85_derive(1, bytes(32), [0])


class SecretDisplayTests(unittest.TestCase):
    def _run_cli(self, word_count=24):
        dice = "1" * main.MIN_DICE_ROLLS
        path = f"m/83696968'/39'/0'/{word_count}'/0'"
        output = io.StringIO()
        with mock.patch("builtins.input", side_effect=[dice, path, "q"]), \
                contextlib.redirect_stdout(output):
            main.main()
        return output.getvalue()

    def test_cli_displays_dice_and_raw_value(self):
        output = self._run_cli()
        self.assertIn("Dice input and raw dice results will be visible", output)
        self.assertIn("1" * main.MIN_DICE_ROLLS, output)

    def test_cli_numbers_12_word_mnemonic_from_one(self):
        output = self._run_cli(word_count=12)
        for index in range(1, 13):
            self.assertRegex(output, rf"(?m)^\s+{index}\. \w+$")
        self.assertNotRegex(output, r"(?m)^\s+13\.")

    def test_cli_numbers_24_word_mnemonic_from_one(self):
        output = self._run_cli()
        for index in range(1, 25):
            self.assertRegex(output, rf"(?m)^\s+{index}\. \w+$")
        self.assertNotRegex(output, r"(?m)^\s+25\.")

    def test_show_dice_option_is_removed(self):
        error = io.StringIO()
        with self.assertRaises(SystemExit):
            with contextlib.redirect_stderr(error):
                main._parse_args(["--show-dice"])

    def test_cli_requires_full_derivation_path(self):
        output = io.StringIO()
        dice = "1" * main.MIN_DICE_ROLLS
        with mock.patch("builtins.input", side_effect=[dice, "2", "q"]), \
                contextlib.redirect_stdout(output):
            main.main()

        self.assertIn("Path must start with m/", output.getvalue())

    def test_cli_rejects_short_dice_input_and_reprompts(self):
        short_dice = "1" * (main.MIN_DICE_ROLLS - 1)
        dice = "1" * main.MIN_DICE_ROLLS
        output = io.StringIO()
        with mock.patch("builtins.input", side_effect=[short_dice, dice, "q"]), \
                contextlib.redirect_stdout(output):
            main.main()

        self.assertIn("At least 100 dice rolls are required", output.getvalue())
        self.assertIn("Dice entropy loaded: 100 rolls", output.getvalue())


if __name__ == "__main__":
    unittest.main()
