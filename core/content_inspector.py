"""
Deep Sensitive Content Inspector (Data Loss Prevention - DLP) for SFTM.
Inspects file buffers and text streams for PII, PCI-DSS, AWS keys, JWTs, and cryptographic private keys.
"""

import math
import re
from typing import Dict, Any, List, Optional


class ContentInspector:
    """
    Data Loss Prevention (DLP) scanner for sensitive patterns and secrets.
    """

    # Common patterns
    SSN_PATTERN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
    EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,7}\b")
    AWS_KEY_PATTERN = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
    JWT_PATTERN = re.compile(r"\beyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*\b")
    PRIVATE_KEY_PATTERN = re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")
    DB_CONN_PATTERN = re.compile(r"(postgres|mysql|mongodb|redis):\/\/[a-zA-Z0-9_-]+:[a-zA-Z0-9_!@#$%^&*()+=~-]+@[a-zA-Z0-9_.-]+:\d+")
    CREDIT_CARD_PATTERN = re.compile(r"\b(?:\d{4}[- ]?){3}\d{4}\b")

    @classmethod
    def _luhn_check(cls, card_number: str) -> bool:
        """Validate credit card number using the standard Luhn algorithm."""
        digits = [int(d) for d in re.sub(r"\D", "", card_number)]
        if len(digits) < 13 or len(digits) > 19:
            return False
        
        checksum = 0
        reverse_digits = digits[::-1]
        for i, digit in enumerate(reverse_digits):
            if i % 2 == 1:
                doubled = digit * 2
                checksum += doubled - 9 if doubled > 9 else doubled
            else:
                checksum += digit
        return checksum % 10 == 0

    @classmethod
    def inspect_text(cls, text: str) -> Dict[str, Any]:
        """
        Inspect plaintext content and return detected sensitive data categories and counts.
        """
        findings = {}
        total_violations = 0

        # 1. AWS Credentials
        aws_matches = cls.AWS_KEY_PATTERN.findall(text)
        if aws_matches:
            findings["aws_access_keys"] = len(aws_matches)
            total_violations += len(aws_matches)

        # 2. Private Keys
        if cls.PRIVATE_KEY_PATTERN.search(text):
            findings["private_keys"] = 1
            total_violations += 1

        # 3. JWT Tokens
        jwt_matches = cls.JWT_PATTERN.findall(text)
        if jwt_matches:
            findings["jwt_tokens"] = len(jwt_matches)
            total_violations += len(jwt_matches)

        # 4. Database Connection Strings
        db_matches = cls.DB_CONN_PATTERN.findall(text)
        if db_matches:
            findings["database_connection_strings"] = len(db_matches)
            total_violations += len(db_matches)

        # 5. Social Security Numbers (PII)
        ssn_matches = cls.SSN_PATTERN.findall(text)
        if ssn_matches:
            findings["ssn_pii"] = len(ssn_matches)
            total_violations += len(ssn_matches)

        # 6. Payment Cards (PCI-DSS) with Luhn validation
        card_candidates = cls.CREDIT_CARD_PATTERN.findall(text)
        valid_cards = [c for c in card_candidates if cls._luhn_check(c)]
        if valid_cards:
            findings["payment_cards_pci"] = len(valid_cards)
            total_violations += len(valid_cards)

        return {
            "has_sensitive_content": total_violations > 0,
            "total_violations": total_violations,
            "findings": findings,
            "categories": list(findings.keys()),
        }

    @classmethod
    def inspect_file(cls, filepath: str, max_bytes: int = 5 * 1024 * 1024) -> Dict[str, Any]:
        """Inspect file content up to max_bytes for sensitive content."""
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read(max_bytes)
                return cls.inspect_text(content)
        except Exception as e:
            return {
                "has_sensitive_content": False,
                "total_violations": 0,
                "findings": {},
                "categories": [],
                "error": str(e),
            }
