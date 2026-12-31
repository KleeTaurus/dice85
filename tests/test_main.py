import contextlib
import io
import os
from pathlib import Path
import re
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


class EndToEndCompatibilityTests(unittest.TestCase):
    # Predictable test-only input; never use it to create real secrets.
    TEST_DICE = "123456" * 16 + "1234"
    GOLDEN_VECTORS = (
        (
            "m/83696968'/39'/0'/12'/0'",
            "exchange coast boy strong corn stairs vendor tape good local tree rescue",
        ),
        (
            "m/83696968'/39'/0'/24'/0'",
            "mother law better wall lecture deer vote manual rally repeat patch detail "
            "key mirror cheap prepare paddle attitude blood autumn destroy phone "
            "picture output",
        ),
        ("m/83696968'/707764'/20'/0'", "+cmXp6twhv80Xk0kQoYk"),
        ("m/83696968'/707785'/10'/0'", "+dbm>2s+cH"),
    )

    def test_dice_to_output_vectors_preserve_compatibility(self):
        dice = main.parse_dice(self.TEST_DICE)
        master_key, chain_code = main.master_from_dice(dice)
        wordlist = main.load_wordlist()

        for path, expected in self.GOLDEN_VECTORS:
            with self.subTest(path=path):
                _, app, _, levels = main.parse_path(path)
                entropy = main.bip85_derive(master_key, chain_code, levels)
                _, _, _, trailing_index = main.APPS[app]
                params = levels[2:-1] if trailing_index else levels[2:]
                result = main.compute(
                    app,
                    params,
                    entropy,
                    wordlist if app == 39 else None,
                )
                self.assertEqual(result, expected)


class SecretDisplayTests(unittest.TestCase):
    def _run_cli(self, word_count=24, path=None):
        dice = "1" * main.MIN_DICE_ROLLS
        path = path or f"m/83696968'/39'/0'/{word_count}'/0'"
        output = io.StringIO()
        with mock.patch("builtins.input", side_effect=[dice, path, "q"]), \
                contextlib.redirect_stdout(output):
            main.main()
        return output.getvalue()

    def _mnemonic_rows(self, output):
        return [
            line for line in output.splitlines()
            if line.startswith("    ") and re.search(r"\d{1,2}\. \w+", line)
        ]

    def test_cli_shows_checksum_once_and_keeps_results_compact(self):
        output = self._run_cli()
        self.assertIn("Dice and generated secrets are visible", output)
        self.assertIn("CHECKSUM", output)
        self.assertEqual(output.count("CHECKSUM"), 1)
        self.assertNotIn("1" * main.MIN_DICE_ROLLS, output)
        self.assertIn("GENERATED SECRET", output)
        self.assertIn("BIP85 path", output)
        self.assertIn("m/83696968'/39'/0'/24'/0'", output)
        self.assertNotIn("\033[", output)

    def test_cli_numbers_12_word_mnemonic_from_one(self):
        output = self._run_cli(word_count=12)
        rows = self._mnemonic_rows(output)
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(len(re.findall(r"\d{1,2}\. ", row)) == 4 for row in rows))
        numbers = [int(n) for row in rows for n in re.findall(r"(\d{1,2})\. ", row)]
        self.assertEqual(numbers, list(range(1, 13)))

    def test_cli_numbers_24_word_mnemonic_from_one(self):
        output = self._run_cli()
        rows = self._mnemonic_rows(output)
        self.assertEqual(len(rows), 6)
        self.assertTrue(all(len(re.findall(r"\d{1,2}\. ", row)) == 4 for row in rows))
        numbers = [int(n) for row in rows for n in re.findall(r"(\d{1,2})\. ", row)]
        self.assertEqual(numbers, list(range(1, 25)))
        column_starts = [
            [match.start(1) for match in re.finditer(r"\d{1,2}\. (\w+)", row)]
            for row in rows
        ]
        self.assertTrue(all(starts == column_starts[0] for starts in column_starts))
        self.assertLessEqual(max(map(len, rows)), 68)

    def test_cli_compactly_displays_password_path_and_value(self):
        output = self._run_cli(path="m/83696968'/707785'/10'/0'")
        self.assertIn("BIP85 path", output)
        self.assertIn("m/83696968'/707785'/10'/0'", output)
        self.assertIn("Base85 Password", output)
        self.assertIn("GENERATED SECRET", output)
        self.assertEqual(output.count("CHECKSUM"), 1)

    def test_paint_uses_color_only_for_tty_without_no_color(self):
        fake_stdout = mock.Mock()
        fake_stdout.isatty.return_value = True
        with mock.patch.object(main.sys, "stdout", fake_stdout):
            self.assertEqual(main.paint("key", "1", "36"), "\033[1;36mkey\033[0m")
            with mock.patch.dict(os.environ, {"NO_COLOR": ""}):
                self.assertEqual(main.paint("key", "1", "36"), "key")

    def test_password_colors_special_uppercase_lowercase_and_digits(self):
        fake_stdout = mock.Mock()
        fake_stdout.isatty.return_value = True
        with mock.patch.object(main.sys, "stdout", fake_stdout):
            self.assertEqual(
                main.paint_password("!Ab12c"),
                "\033[34m!\033[0m"
                "\033[31mA\033[0m"
                "\033[30mb\033[0m"
                "\033[32m12\033[0m"
                "\033[30mc\033[0m",
            )
            with mock.patch.dict(os.environ, {"NO_COLOR": ""}):
                self.assertEqual(main.paint_password("!Ab12c"), "!Ab12c")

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
        self.assertIn("DICE LOADED  100 rolls", output.getvalue())


if __name__ == "__main__":
    unittest.main()
