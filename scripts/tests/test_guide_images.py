"""Tests for scripts/guide-images.py. Run: python -m unittest discover -s scripts/tests (python3 on macOS)."""
import importlib.util
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "guide-images.py"
spec = importlib.util.spec_from_file_location("guide_images", SCRIPT)
gi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gi)


class WriteSvg(unittest.TestCase):
    def test_svg_is_utf8_with_lf_on_every_platform(self):
        # On Windows, Path.write_text defaults to the ANSI code page and CRLF: “ became 0x93 and lines ended in \r\n.
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "a.svg"
            gi.write_svg(out, "<svg>\n<desc>Choose “New case”</desc>\n</svg>\n")
            self.assertEqual(
                out.read_bytes(),
                "<svg>\n<desc>Choose “New case”</desc>\n</svg>\n".encode("utf-8"),
            )


if __name__ == "__main__":
    unittest.main()
