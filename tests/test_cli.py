import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from cipherx.cli import main


class CLITests(unittest.TestCase):
    def test_analyze_command_emits_json(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = main(
                ["analyze", "--type", "url", "--input", "https://example.com"]
            )
        self.assertEqual(status, 0)
        self.assertIn('"type": "url"', output.getvalue())

    def test_file_input_is_bounded_and_invalid_utf8_is_reported(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "oversized.txt"
            path.write_text("x" * 20_001, encoding="utf-8")
            errors = io.StringIO()
            with contextlib.redirect_stderr(errors):
                status = main(["analyze", "--type", "email", "--file", str(path)])
            self.assertEqual(status, 2)
            self.assertIn("must not exceed", errors.getvalue())

            path.write_bytes(b"\xff")
            with contextlib.redirect_stderr(io.StringIO()):
                status = main(["analyze", "--type", "email", "--file", str(path)])
            self.assertEqual(status, 2)

    def test_missing_file_returns_a_cli_error(self):
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            status = main(["analyze", "--type", "url", "--file", "/no/such/file"])
        self.assertEqual(status, 2)
        self.assertIn("cipherx:", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
