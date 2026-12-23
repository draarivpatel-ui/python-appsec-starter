"""Behaviour the README and the threat model promise, checked through the public API."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

from appsec_starter import (
    AppSecWSGIMiddleware,
    SecurityConfig,
    assert_safe_redirect,
    inspect_filename,
    issue_csrf_token,
    parse_cookie_header,
    parse_query_params,
    redact_log_text,
    redact_log_value,
    resolve_within_root,
    safe_log_json,
    serialize_cookie,
    validate_outbound_url,
    verify_double_submit,
)
from appsec_starter.adapters.asgi import AppSecASGIMiddleware
from appsec_starter.adapters.flask import install_flask_security
from appsec_starter.errors import CookieSecurityError, PathSecurityError, QuerySecurityError, UrlSecurityError
from tests.helpers import test_config


class QueryTests(unittest.TestCase):
    def test_literal_plus_is_ordinary_text(self):
        for query, value in (
            ("q=c%2B%2B", "c++"),
            ("tel=%2B15551234567", "+15551234567"),
            ("since=2026-01-01T00%3A00%3A00%2B00%3A00", "2026-01-01T00:00:00+00:00"),
            ("q=100%25", "100%"),
            ("q=50%25+off", "50% off"),
        ):
            with self.subTest(query=query):
                self.assertEqual([value], list(parse_query_params(query).values()))

    def test_nested_encoding_next_to_a_lone_percent_is_rejected(self):
        for query in ("a=%2527", "a=%2527%25", "a=%25%2527", "a=%252e%252e%25zz"):
            with self.subTest(query=query):
                with self.assertRaises(QuerySecurityError):
                    parse_query_params(query)


class FlaskQueryTests(unittest.TestCase):
    def guard(self, query):
        hooks = []
        app = types.SimpleNamespace(before_request=hooks.append, after_request=lambda hook: None)
        install_flask_security(app, config=test_config())
        flask = types.ModuleType("flask")
        flask.request = types.SimpleNamespace(query_string=query)
        flask.Response = lambda body, status, mimetype: (status, json.loads(body)["error"]["code"])
        with mock.patch.dict(sys.modules, {"flask": flask}):
            return hooks[0]()

    def test_raw_bytes_do_not_switch_the_query_check_off(self):
        self.assertIsNone(self.guard(b"page=1"))
        self.assertIsNone(self.guard("q=\u00d6l".encode("utf-8")))
        self.assertEqual((400, "ERR_QUERY_DUPLICATE"), self.guard(b"a=1&a=2&z=\xc3\xa9"))
        self.assertEqual((400, "ERR_QUERY_NOSQL_OPERATOR"), self.guard(b"$where=1&z=\xc3\xa9"))
        self.assertEqual((400, "ERR_QUERY_UTF8"), self.guard(b"page=1&z=\xff"))


class UrlTests(unittest.TestCase):
    def test_redirect_keeps_its_escapes(self):
        for target in ("/search?q=a%26b", "/a%20b", "/caf%C3%A9", "/x?u=%2Flogin", "/x?q=c%2B%2B"):
            with self.subTest(target=target):
                self.assertEqual(target, assert_safe_redirect(target))

    def test_redirect_is_always_ascii(self):
        self.assertEqual("/caf%C3%A9", assert_safe_redirect("/caf\u00e9"))

    def test_redirect_goes_to_the_host_that_was_checked(self):
        location = assert_safe_redirect("https://M\u00fcnchen.example./p?q=a%26b", allowed_hosts=("m\u00fcnchen.example",))
        self.assertEqual("https://xn--mnchen-3ya.example/p?q=a%26b", location)

    def test_outbound_url_keeps_its_escapes(self):
        for url in ("https://api.example.com/s?q=a%26b%3Dc", "https://api.example.com/a%20b%3Fc"):
            with self.subTest(url=url):
                self.assertEqual(url, validate_outbound_url(url).normalized)

    def test_hosts_that_a_browser_reads_as_ipv4_are_rejected(self):
        for host in ("0x7f.0x.0x.1", "127.0.0.0x1", "1.2.3.4.5", "example.0x1"):
            with self.subTest(host=host):
                with self.assertRaises(UrlSecurityError):
                    validate_outbound_url("https://" + host + "/")

    def test_addresses_that_are_not_public_are_rejected_on_every_python(self):
        for host in ("2002:7f00:1::", "64:ff9b:1::7f00:1", "fec0::1", "3fff::1"):
            with self.subTest(host=host):
                with self.assertRaises(UrlSecurityError):
                    validate_outbound_url("https://[" + host + "]/")
        self.assertTrue(validate_outbound_url("https://[2606:4700::1111]/").public)

    def test_home_network_names_are_internal(self):
        with self.assertRaises(UrlSecurityError):
            validate_outbound_url("https://router.home.arpa/")


class ReviewTests(unittest.TestCase):
    def test_escaped_question_mark_does_not_hide_dot_segments(self):
        for target in ("/a%3F/../x", "/a%3F/%2e%2e/x", "/a%3f/.%2E/x"):
            with self.subTest(target=target):
                with self.assertRaises(UrlSecurityError):
                    assert_safe_redirect(target)
        for target in ("/a%3F/x..y", "/s?q=/../a", "/s?next=%2F..%2Fa"):
            with self.subTest(target=target):
                self.assertEqual(target, assert_safe_redirect(target))

    def test_sharp_s_and_final_sigma_hosts_are_the_ones_browsers_use(self):
        for host, ascii_host in (
            ("stra\u00dfe.example", "xn--strae-oqa.example"),
            ("\u03b2\u03cc\u03bb\u03bf\u03c2.example", "xn--nxasmm1c.example"),
            ("example.\u0392\u038c\u039b\u039f\u03a3", "example.xn--nxasmq6b"),
            ("example.\u039f\u03a3-1", "example.xn---1-ibcq"),
        ):
            with self.subTest(host=ascii_host):
                url = "https://" + ascii_host + "/"
                for allowed in (host, ascii_host):
                    self.assertEqual(url, assert_safe_redirect("https://" + host + "/", allowed_hosts=(allowed,)))
                self.assertEqual(url, assert_safe_redirect(url, allowed_hosts=(host,)))
                self.assertEqual(url, validate_outbound_url("https://" + host + "/").normalized)
        with self.assertRaises(UrlSecurityError):
            assert_safe_redirect("https://stra\u00dfe.example/", allowed_hosts=("strasse.example",))

    def test_sharp_s_host_in_the_allowlist_does_not_block_the_others(self):
        allowed = ("stra\u00dfe.example", "example.com")
        self.assertEqual("https://example.com/", assert_safe_redirect("https://example.com/", allowed_hosts=allowed))
        self.assertEqual("example.com", validate_outbound_url("https://example.com/", allowed_hosts=allowed).hostname)

    def test_home_arpa_itself_is_internal(self):
        with self.assertRaises(UrlSecurityError):
            validate_outbound_url("https://home.arpa/")

    def test_glued_email_addresses_are_all_redacted(self):
        for joint in ("+", "-", "%", "."):
            with self.subTest(joint=joint):
                text = redact_log_text("bob@example.com" + joint + "alice@example.org")
                self.assertNotIn("alice", text)
                self.assertNotIn("bob", text)

    def test_more_authorization_schemes_are_redacted(self):
        for scheme in ("DPoP", "OAuth", "Bot", "SSWS", "SharedKey", "AWS", "SCRAM-SHA-256", "vapid"):
            with self.subTest(scheme=scheme):
                self.assertNotIn("hunter2", redact_log_text("Authorization: " + scheme + " hunter2hunter2"))

    def test_secret_field_names_are_redacted(self):
        for name in ("private_key", "access_key", "accessKey", "SECRET_KEY"):
            with self.subTest(name=name):
                self.assertEqual({name: "<redacted>"}, redact_log_value({name: "hunter2"}))

    def test_spaces_around_content_length_are_allowed(self):
        check = MiddlewareTests()
        for value in ("5 ", " 5", "5\t"):
            with self.subTest(value=value):
                self.assertEqual(200, check.wsgi("POST", value))
                self.assertEqual(200, check.asgi("POST", [(b"content-length", value.encode())]))
        self.assertEqual(400, check.wsgi("POST", "  "))


class LogTests(unittest.TestCase):
    def test_c1_controls_are_escaped(self):
        self.assertEqual("a\\x85b\\x9b31m", redact_log_text("a\u0085b\u009b31m"))

    def test_common_secret_spellings_are_redacted(self):
        for text in (
            "Authorization: Basic hunter2hunter2",
            "Proxy-Authorization: Digest username=\"x\", response=\"hunter2\"",
            '{"password": "hunter2"}',
            '{"password": "two words hunter2"}',
            "{'api_key': 'hunter2'}",
            '{\\"password\\": \\"hunter2\\"}',
            "access_token=hunter2",
            "accessToken=hunter2",
            "db_password=hunter2",
            "aws_secret_access_key=hunter2",
            "session_id=hunter2",
            "'HTTP_COOKIE': 'a=1; b=hunter2'",
            "Authorization: DPoP hunter2",
            '{"Authorization": "Custom hunter2"}',
            '{"Authorization": ["Basic hunter2"]}',
            'Authorization: Signature keyId="a", headers="(request-target) date", signature="hunter2"',
            "Authorization: AWS4-HMAC-SHA256 Credential=a/b, SignedHeaders=host;x-amz-date, Signature=hunter2",
            '{\\"password\\": \\"two words hunter2\\"}',
            "SECRET_KEY=hunter2",
            "private_key=hunter2",
            "password1=hunter2",
            "PHPSESSID=hunter2",
            "password=b'two words hunter2'",
            'password="ab"hunter2',
        ):
            with self.subTest(text=text):
                self.assertNotIn("hunter2", redact_log_text(text))

    def test_fields_next_to_a_secret_are_kept(self):
        for text in (
            '{"password": "two words", "ip": "192.0.2.1"}',
            '{\\"password\\": \\"two words\\", \\"ip\\": \\"192.0.2.1\\"}',
            '{"Authorization": "Basic abc==", "ip": "192.0.2.1"}',
            'Authorization: Digest username="x", response="y" 192.0.2.1',
        ):
            with self.subTest(text=text):
                self.assertIn("192.0.2.1", redact_log_text(text))

    def test_secret_names_are_known_as_field_names_too(self):
        fields = {"access_key": "hunter2", "private_key": "hunter2", "PHPSESSID": "hunter2"}
        self.assertNotIn("hunter2", safe_log_json("login", fields))

    def test_ordinary_text_is_unchanged(self):
        for text in ("the token was fine", "secretary: Ann", "tokens=50", "GET /items?page=2 200", "cookies are on"):
            with self.subTest(text=text):
                self.assertEqual(text, redact_log_text(text))

    def test_given_secrets_are_redacted_everywhere(self):
        secret = "0123456789"
        for secrets in ((secret,), secret, iter([secret]), (secret[:8], secret)):
            line = safe_log_json("login " + secret, {"a": secret, "b": [secret], secret: 1}, secrets=secrets)
            self.assertNotIn(secret[-2:], line)

    def test_fields_cannot_rename_the_event(self):
        self.assertEqual("login", json.loads(safe_log_json("login", {"event": "logout"}))["event"])

    def test_line_is_standard_json(self):
        self.assertEqual({"x": "nan"}, redact_log_value({"x": float("nan")}))

    def test_long_text_is_handled_in_linear_time(self):
        start = time.perf_counter()
        redact_log_text("a." * 10000 + "@" + "b." * 10000)
        self.assertLess(time.perf_counter() - start, 2)


class CookieTests(unittest.TestCase):
    def test_quoted_value_is_accepted(self):
        self.assertEqual({"pref": '"dark"', "b": "1"}, dict(parse_cookie_header('pref="dark"; b=1')))
        for header in ('a="', 'a="x', 'a=x"', 'a="x"y"', 'a="x y"'):
            with self.subTest(header=header):
                with self.assertRaises(CookieSecurityError):
                    parse_cookie_header(header)

    def test_odd_types_are_clean_errors(self):
        with self.assertRaises(CookieSecurityError):
            serialize_cookie("a", "b", max_age=True)
        self.assertFalse(verify_double_submit("\ud800", "\ud800", "c" * 40))


class PathTests(unittest.TestCase):
    def test_filename_that_is_not_text_is_a_clean_error(self):
        for name in ("%FF.txt", "\ud800.txt"):
            with self.subTest(name=ascii(name)):
                with self.assertRaises(PathSecurityError):
                    inspect_filename(name)

    def test_truncated_filename_has_no_trailing_dot(self):
        self.assertEqual("a" * 123 + ".txt", inspect_filename("a" * 123 + ".txt." + "b" * 20).sanitized)

    def test_unusable_new_path_is_a_clean_error(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "file.txt").write_text("x", encoding="utf-8")
            for candidate in ("file.txt/x", "n" * 300):
                with self.subTest(candidate=candidate[:12]):
                    with self.assertRaises(PathSecurityError):
                        resolve_within_root(root, candidate, must_exist=False)


class ConfigTests(unittest.TestCase):
    def test_documentation_examples_are_not_production_secrets(self):
        good = "g" * 43
        for name in ("APPSEC_SESSION_SECRET", "APPSEC_CSRF_SECRET"):
            env = {"APPSEC_ENV": "production", "APPSEC_SESSION_SECRET": good, "APPSEC_CSRF_SECRET": good}
            SecurityConfig.from_env(env)
            env[name] = "paste-a-random-32-byte-url-safe-value"
            with self.assertRaisesRegex(ValueError, name) as caught:
                SecurityConfig.from_env(env)
            self.assertNotIn("32-byte", str(caught.exception))

    def test_documentation_examples_are_refused_without_the_environment_too(self):
        example = "paste-a-random-32-byte-url-safe-value"
        SecurityConfig(session_secret=example)
        with self.assertRaises(ValueError):
            SecurityConfig().production_copy(example, "g" * 43)
        with self.assertRaises(ValueError):
            SecurityConfig(environment="production", csrf_secret=example)


class MiddlewareTests(unittest.TestCase):
    def wsgi(self, method, length, path="/", **options):
        statuses = []

        def app(environ, start_response):
            start_response("200 OK", [])
            return [b""]

        environ = {"REQUEST_METHOD": method, "PATH_INFO": path, "CONTENT_LENGTH": length}
        middleware = AppSecWSGIMiddleware(app, config=test_config(), **options)
        middleware(environ, lambda status, headers, exc_info=None: statuses.append(int(status[:3])))
        return statuses[0]

    def asgi(self, method, headers, path="/", config=None, **options):
        statuses = []

        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})

        async def send(message):
            if message["type"] == "http.response.start":
                statuses.append(message["status"])

        scope = {"type": "http", "method": method, "path": path, "query_string": b"", "headers": headers}
        asyncio.run(AppSecASGIMiddleware(app, config=config or test_config(), **options)(scope, None, send))
        return statuses[0]

    def test_body_size_is_checked_for_every_method(self):
        for method, options in (("GET", {}), ("REPORT", {}), ("PUT", {"csrf_methods": ("POST",)})):
            with self.subTest(method=method):
                self.assertEqual(413, self.wsgi(method, "70000", **options))
                self.assertEqual(413, self.asgi(method, [(b"content-length", b"70000")], **options))

    def test_content_length_is_digits_only(self):
        for value, status in (("1_0", 400), ("+5", 400), ("-1", 400), ("5", 200), ("0", 200), ("", 200), ("9" * 5000, 413)):
            with self.subTest(value=value[:5]):
                self.assertEqual(status, self.wsgi("POST", value))
                self.assertEqual(status, self.asgi("POST", [(b"content-length", value.encode())]))

    def test_trailing_slash_in_the_protected_path_does_not_matter(self):
        for path in ("/api/submit", "/api/submit/", "/api/submit/x"):
            for item in ("/api/submit", "/api/submit/"):
                with self.subTest(path=path, item=item):
                    self.assertEqual(403, self.wsgi("POST", "2", path, csrf_protect_paths=(item,)))
                    self.assertEqual(403, self.asgi("POST", [], path, csrf_protect_paths=(item,)))
        self.assertEqual(200, self.wsgi("POST", "2", "/api/submitted", csrf_protect_paths=("/api/submit/",)))

    def test_empty_csrf_methods_mean_the_defaults_in_both(self):
        options = {"csrf_protect_paths": ("/",), "csrf_methods": ()}
        self.assertEqual(403, self.wsgi("POST", "2", **options))
        self.assertEqual(403, self.asgi("POST", [], **options))

    def test_cookies_split_over_several_fields_are_joined(self):
        config = test_config()
        token = issue_csrf_token(config.csrf_secret)
        cookie = (b"cookie", (config.csrf_cookie_name + "=" + token).encode())
        headers = [(b"x-csrf-token", token.encode()), cookie, (b"cookie", b"theme=dark")]
        options = {"path": "/submit", "config": config, "csrf_protect_paths": ("/submit",)}
        self.assertEqual(200, self.asgi("POST", headers, **options))
        self.assertEqual(403, self.asgi("POST", headers + [cookie], **options))


if __name__ == "__main__":
    unittest.main()
