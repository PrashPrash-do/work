import pathlib
import unittest

from analyzer import analyze

here = pathlib.Path(__file__).parent


class AnalyzerTests(unittest.TestCase):
    def test_phish(self):
        r = analyze((here / "sample_phish.eml").read_text())
        self.assertEqual(r["verdict"], "Likely phishing")
        titles = {f["title"] for f in r["findings"]}
        self.assertIn("Link text hides the real address", titles)
        self.assertIn("Lookalike sender domain", titles)

    def test_clean(self):
        self.assertEqual(analyze((here / "sample_clean.eml").read_text())["score"], 0)


if __name__ == "__main__":
    unittest.main()
