import contextlib
import io
import unittest
import warnings
from unittest import mock

import main


class DiceParsingTests(unittest.TestCase):
    def test_parse_dice_ignores_documented_separators(self):
        self.assertEqual(main.parse_dice("1 2,3\t4\n5;6，1"), "1234561")

    def test_parse_dice_rejects_empty_or_out_of_range_values(self):
        for value in ("", "1 2 0", "1 2 7"):
            with self.subTest(value=value), self.assertRaises(main.B85Error):
                main.parse_dice(value)


class PathValidationTests(unittest.TestCase):
    def test_parse_path_accepts_valid_hardened_path(self):
        parsed = main.parse_path("m/83696968'/128169'/16'/0'")
        self.assertEqual(parsed[1], 128169)
        self.assertEqual(parsed[3], [83696968, 128169, 16, 0])

    def test_parse_path_rejects_non_ascii_digits(self):
        with self.assertRaisesRegex(main.B85Error, "not a valid number"):
            main.parse_path("m/83696968'/39'/０'/24'/0'")

    def test_parse_path_rejects_unhardened_levels(self):
        with self.assertRaisesRegex(main.B85Error, "not hardened"):
            main.parse_path("m/83696968/39'/0'/12'/0'")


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
    def _run_cli(self, show_dice):
        dice = "1" * 50
        path = "m/83696968'/128169'/16'/0'"
        user_inputs = [dice, path, "q"] if show_dice else [path, "q"]
        output = io.StringIO()
        with mock.patch("builtins.input", side_effect=user_inputs), \
                mock.patch.object(main.getpass, "getpass", return_value=dice) as getpass_mock, \
                contextlib.redirect_stdout(output):
            main.main(show_dice=show_dice)
        return output.getvalue(), getpass_mock

    def test_cli_hides_dice_input_and_raw_value_by_default(self):
        output, getpass_mock = self._run_cli(show_dice=False)
        self.assertEqual(getpass_mock.call_count, 1)
        self.assertNotIn("1" * 50, output)
        self.assertIn("<hidden: 50 rolls>", output)

    def test_cli_can_explicitly_show_dice(self):
        output, getpass_mock = self._run_cli(show_dice=True)
        getpass_mock.assert_not_called()
        self.assertIn("1" * 50, output)

    def test_cli_exits_if_terminal_cannot_hide_input(self):
        output = io.StringIO()

        def warn_about_echo(_prompt):
            warnings.warn("echo unavailable", main.getpass.GetPassWarning)
            return "visible fallback"

        with mock.patch("builtins.input") as input_mock, \
                mock.patch.object(
                    main.getpass,
                    "getpass",
                    side_effect=warn_about_echo,
                ), \
                contextlib.redirect_stdout(output):
            main.main()

        input_mock.assert_not_called()
        self.assertIn("exiting without reading dice", output.getvalue())

    def test_show_dice_option_is_available(self):
        self.assertTrue(main._parse_args(["--show-dice"]).show_dice)


if __name__ == "__main__":
    unittest.main()
