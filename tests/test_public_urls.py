import sys
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import public_urls

class UrlTests(unittest.TestCase):
    def test_schemes_credentials_ports_and_nonpublic_literals(self):
        self.assertEqual(public_urls.web_host("https://vendor.com/notice"), "vendor.com")
        for value in ("file:///etc/passwd", "javascript:alert(1)", "https://u:p@vendor.com",
                      "https://vendor.com:8080", "https://127.0.0.1", "https://[::1]",
                      "https://localhost", "https://metadata.internal", "https://vendor.com\\x",
                      "https://vendor.com\n/x", None):
            self.assertIsNone(public_urls.web_host(value), value)

    def test_no_dns_or_request_for_unapproved_hosts(self):
        with patch("public_urls.socket.getaddrinfo") as dns:
            for url in ("https://unapproved.com/path", "http://vendor.com/path"):
                self.assertFalse(public_urls.allowed_article(url, {"vendor.com"}))
            dns.assert_not_called()

    def test_fail_closed_mixed_or_missing_dns(self):
        with patch("public_urls.socket.getaddrinfo") as dns:
            for answers in ([], [(None,None,None,None,("8.8.8.8",443)),(None,None,None,None,("127.0.0.1",443))]):
                dns.return_value = answers
                self.assertFalse(public_urls.allowed_article("https://vendor.com/a", {"vendor.com"}))
            dns.return_value = [(None,None,None,None,("8.8.8.8",443))]
            self.assertTrue(public_urls.allowed_article("https://vendor.com/a", {"vendor.com"}))
            dns.side_effect = OSError("DNS unavailable")
            self.assertFalse(public_urls.allowed_article("https://vendor.com/a", {"vendor.com"}))
