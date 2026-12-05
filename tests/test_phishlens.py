import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from phishlens.analyzer import analyze_file, analyze_bytes, base_domain, _lookalike
from phishlens.cli import main

S = pathlib.Path(__file__).resolve().parents[1] / "samples"


def rules(r):
    return {f.rule for f in r.findings}


class T(unittest.TestCase):
    def test_bank_phish(self):
        r = analyze_file(S / "phish_bank.eml")
        self.assertEqual(r.verdict, "likely phishing")
        for x in ("reply-to-mismatch", "display-name-spoof", "spf-fail", "dmarc-fail",
                  "link-text-mismatch", "ip-url", "double-extension", "urgency-language"):
            self.assertIn(x, rules(r))

    def test_paypal_phish(self):
        r = analyze_file(S / "phish_paypal.eml")
        self.assertIn("lookalike-domain", rules(r))
        self.assertIn("punycode", rules(r))
        self.assertIn("shortener", rules(r))

    def test_legit(self):
        r = analyze_file(S / "legit_newsletter.eml")
        self.assertEqual(r.verdict, "likely safe")
        self.assertEqual(r.findings, [])

    def test_base_domain(self):
        self.assertEqual(base_domain("a.b.absa.co.za"), "absa.co.za")
        self.assertEqual(base_domain("mail.google.com"), "google.com")

    def test_lookalike(self):
        self.assertIsNone(_lookalike("www.paypal.com"))
        self.assertIsNotNone(_lookalike("paypa1.com"))
        self.assertIsNotNone(_lookalike("microsoft-login.net"))

    def test_score_capped(self):
        self.assertLessEqual(analyze_file(S / "phish_bank.eml").score, 100)

    def test_empty_message(self):
        r = analyze_bytes(b"Subject: hi\n\nhello")
        self.assertEqual(r.verdict, "likely safe")

    def test_cli_fail_on(self):
        self.assertEqual(main([str(S), "--fail-on", "60", "--format", "json", "--output", "/tmp/o.json"]), 1)
        self.assertEqual(main([str(S / "legit_newsletter.eml"), "--fail-on", "30", "--output", "/tmp/o2.txt"]), 0)

    def test_html_escape(self):
        from phishlens.report import to_html
        r = analyze_bytes(b"Subject: <script>x</script>\nFrom: a@b.com\n\nhi")
        self.assertNotIn("<script>", to_html([r]))


if __name__ == "__main__":
    unittest.main()
