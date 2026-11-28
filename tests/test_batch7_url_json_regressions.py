"""Batch 7 regressions for unresolved hostnames and integer digit limits."""
from __future__ import annotations

import socket
import unittest
from unittest import mock

from appsec_starter import inspect_json_bytes, parse_json_bytes, validate_outbound_url
from appsec_starter.errors import JsonSecurityError, UrlSecurityError


class TestBatch7UnresolvedHostnames(unittest.TestCase):
    def test_unresolved_hostname_is_unknown_not_public(self):
        result = validate_outbound_url("https://example.com/admin", resolve=False)
        self.assertEqual(result.ip_class, "hostname-unresolved")
        self.assertIsNone(result.public)

    def test_single_label_hostname_is_rejected_by_default(self):
        with self.assertRaises(UrlSecurityError) as caught:
            validate_outbound_url("https://intranet/admin", resolve=False)
        self.assertEqual(caught.exception.code, "ERR_OUTBOUND_SINGLE_LABEL")

    def test_unicode_root_separator_does_not_bypass_single_label_policy(self):
        with self.assertRaises(UrlSecurityError) as caught:
            validate_outbound_url("https://intranet\u3002/admin", resolve=False)
        self.assertEqual(caught.exception.code, "ERR_OUTBOUND_SINGLE_LABEL")

    def test_ascii_root_dot_is_trimmed_on_canonical_hostname(self):
        result = validate_outbound_url("https://example.com./admin", resolve=False)
        self.assertEqual(result.hostname, "example.com")
        self.assertEqual(result.ip_class, "hostname-unresolved")
        self.assertIsNone(result.public)

    def test_root_only_hostnames_are_rejected(self):
        for host in (".", "..", "\u3002", "\u3002\u3002"):
            with self.subTest(host=host):
                with self.assertRaises(UrlSecurityError):
                    validate_outbound_url("https://" + host + "/admin", resolve=False)

    def test_single_label_hostname_requires_explicit_opt_in(self):
        result = validate_outbound_url(
            "https://intranet/admin",
            resolve=False,
            allow_single_label_hostnames=True,
        )
        self.assertEqual(result.hostname, "intranet")
        self.assertEqual(result.ip_class, "hostname-unresolved")
        self.assertIsNone(result.public)

    def test_allowlisted_single_label_is_still_rejected_without_opt_in(self):
        with self.assertRaises(UrlSecurityError) as caught:
            validate_outbound_url(
                "https://intranet/admin",
                allowed_hosts=("intranet",),
                resolve=False,
            )
        self.assertEqual(caught.exception.code, "ERR_OUTBOUND_SINGLE_LABEL")

    def test_resolution_evidence_can_mark_hostname_public(self):
        def fake_getaddrinfo(host, port, type=socket.SOCK_STREAM):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

        with mock.patch("socket.getaddrinfo", side_effect=fake_getaddrinfo):
            result = validate_outbound_url("https://example.com/admin", resolve=True)
        self.assertEqual(result.ip_class, "hostname-resolved")
        self.assertIs(result.public, True)


class TestBatch7JsonIntegerDigits(unittest.TestCase):
    def test_interpreter_integer_digit_limit_is_typed(self):
        payload = b'{"n":' + b"1" * 5000 + b"}"
        with self.assertRaises(JsonSecurityError) as caught:
            parse_json_bytes(payload)
        self.assertEqual(caught.exception.code, "ERR_JSON_NUMBER_DIGITS")

    def test_interpreter_integer_digit_limit_is_typed_for_text_shape(self):
        payload = b'{"n":-' + b"1" * 5000 + b"}"
        with self.assertRaises(JsonSecurityError) as caught:
            parse_json_bytes(payload)
        self.assertEqual(caught.exception.code, "ERR_JSON_NUMBER_DIGITS")

    def test_inspection_converts_integer_digit_limit_to_finding(self):
        payload = b'{"n":' + b"1" * 5000 + b"}"
        result = inspect_json_bytes(payload)
        self.assertFalse(result.ok)
        self.assertEqual(result.findings, ("ERR_JSON_NUMBER_DIGITS",))


if __name__ == "__main__":
    unittest.main()
