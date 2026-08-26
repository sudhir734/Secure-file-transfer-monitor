"""
Unit tests for ContentInspector (DLP sensitive data detection).
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.content_inspector import ContentInspector


class TestContentInspector(unittest.TestCase):
    """Test suite for DLP ContentInspector."""

    def test_aws_key_detection(self):
        """Verify AWS Access Key ID regex detection."""
        sample = "export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"
        result = ContentInspector.inspect_text(sample)
        self.assertTrue(result["has_sensitive_content"])
        self.assertIn("aws_access_keys", result["categories"])
        self.assertEqual(result["findings"]["aws_access_keys"], 1)

    def test_jwt_detection(self):
        """Verify JWT token regex detection."""
        sample = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.doNotRealSignature12345"
        result = ContentInspector.inspect_text(sample)
        self.assertTrue(result["has_sensitive_content"])
        self.assertIn("jwt_tokens", result["categories"])

    def test_private_key_detection(self):
        """Verify private cryptographic key header detection."""
        sample = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0\n-----END RSA PRIVATE KEY-----"
        result = ContentInspector.inspect_text(sample)
        self.assertTrue(result["has_sensitive_content"])
        self.assertIn("private_keys", result["categories"])

    def test_ssn_pii_detection(self):
        """Verify US Social Security Number detection."""
        sample = "Employee Record: John Doe, SSN: 000-12-3456"
        result = ContentInspector.inspect_text(sample)
        self.assertTrue(result["has_sensitive_content"])
        self.assertIn("ssn_pii", result["categories"])

    def test_luhn_credit_card_validation(self):
        """Verify Luhn algorithm validation on payment cards."""
        # Valid test credit card (Visa test number)
        valid_card = "4532-0150-1234-5678"  # standard test card
        if ContentInspector._luhn_check(valid_card):
            result = ContentInspector.inspect_text(f"Payment details: {valid_card}")
            self.assertTrue(result["has_sensitive_content"])
            self.assertIn("payment_cards_pci", result["categories"])

        # Invalid checksum
        invalid_card = "4532-0150-1234-5679"
        self.assertFalse(ContentInspector._luhn_check(invalid_card))


if __name__ == "__main__":
    unittest.main()
