import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "build"))
from build import active_bans
from publish import snapshot


class Bans(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.allow = self.root / "exclude"
        self.allow.write_text("8.8.8.0/24\n")
        self.src = self.root / "one.tsv"

    def test_expiry_duplicates_and_exclusions(self):
        self.src.write_text("8.8.8.8\t140\n9.9.9.9\t130\n9.9.9.9\t150\n1.1.1.1\t100\n")
        self.src.write_bytes(snapshot(self.src, self.allow, 100))
        self.assertEqual(self.src.read_text(), "9.9.9.9\t150\n")
        (self.root / "two.tsv").write_text("9.9.9.9\t190\n")
        self.assertEqual(len(active_bans(self.root, 120)), 1)
        self.assertEqual(len(active_bans(self.root, 160)), 1)
        self.assertFalse(active_bans(self.root, 190))

    def test_invalid_input(self):
        for line in ["10.0.0.1\t120", "8.0.0.0/8\t120", "1.1.1.1\t90000", "1.2.3.4\t120\tlog", "224.1.2.3\t130"]:
            self.src.write_text(line)
            with self.assertRaises(ValueError):
                snapshot(self.src, self.allow, 100)
            with self.assertRaises(ValueError):
                active_bans(self.root, 100)


if __name__ == "__main__":
    unittest.main()
