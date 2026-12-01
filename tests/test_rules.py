"""Unit tests for the pure scope rules."""

from __future__ import annotations

import unittest

from cookiejar_review.rules import (
    DomainTree,
    default_path,
    domain_match,
    is_in_domain,
    normalize_host,
    path_match,
    split_host,
)


class TestPathMatch(unittest.TestCase):
    """Path is a directory boundary, not a string prefix."""

    def test_exact_path(self):
        self.assertTrue(path_match("/app", "/app"))

    def test_child_directory(self):
        self.assertTrue(path_match("/app/settings", "/app"))

    def test_prefix_without_boundary_is_not_a_match(self):
        self.assertFalse(path_match("/apple", "/app"))
        self.assertFalse(path_match("/application/x", "/app"))

    def test_trailing_slash_cookie_path_matches_prefix(self):
        self.assertTrue(path_match("/app/settings", "/app/"))
        self.assertTrue(path_match("/app/", "/app/"))

    def test_root_matches_everything(self):
        self.assertTrue(path_match("/anything/at/all", "/"))

    def test_sibling_is_not_a_match(self):
        self.assertFalse(path_match("/app2/x", "/app"))

    def test_non_absolute_inputs_never_match(self):
        self.assertFalse(path_match("app/x", "/app"))
        self.assertFalse(path_match("/app", "app"))


class TestDefaultPath(unittest.TestCase):
    def test_deep_path_uses_directory(self):
        self.assertEqual(default_path("/a/b/c"), "/a/b")

    def test_single_segment_is_root(self):
        self.assertEqual(default_path("/a"), "/")

    def test_bare_root(self):
        self.assertEqual(default_path("/"), "/")


class TestDomainMatch(unittest.TestCase):
    def test_subdomain_matches(self):
        self.assertTrue(domain_match("a.example.com", "example.com"))

    def test_equal_matches(self):
        self.assertTrue(domain_match("example.com", "example.com"))

    def test_sibling_does_not_match(self):
        self.assertFalse(domain_match("other.com", "example.com"))

    def test_boundary_is_respected(self):
        self.assertFalse(domain_match("badexample.com", "example.com"))

    def test_normalization(self):
        self.assertEqual(normalize_host("  .App.Example.COM. "), "app.example.com")


class TestIpHandling(unittest.TestCase):
    def test_ip_host_never_domain_matches_a_domain(self):
        self.assertFalse(is_in_domain("127.0.0.1", "0.0.1"))

    def test_exact_ip_matches(self):
        self.assertTrue(is_in_domain("127.0.0.1", "127.0.0.1"))


class TestSplitHost(unittest.TestCase):
    def test_port_is_removed(self):
        self.assertEqual(split_host("app.example.com:8443"), ("app.example.com", 8443))

    def test_bare_host(self):
        self.assertEqual(split_host("app.example.com"), ("app.example.com", None))

    def test_ipv6_literal(self):
        self.assertEqual(split_host("[::1]:8080"), ("[::1]", 8080))


class TestDomainTree(unittest.TestCase):
    def setUp(self):
        self.tree = DomainTree(
            public_suffixes=["com", "test", "co.uk", "uk"],
            domain_parents={
                "app.example.com": "example.com",
                "shop.example.com": "example.com",
                "example.com": "com",
                "com": None,
            },
        )

    def test_registrable_domain(self):
        self.assertEqual(self.tree.registrable_domain("app.example.com"), "example.com")

    def test_multi_label_public_suffix(self):
        self.assertEqual(self.tree.registrable_domain("shop.example.co.uk"), "example.co.uk")

    def test_public_suffix_itself_has_no_registrable_domain(self):
        self.assertIsNone(self.tree.registrable_domain("com"))

    def test_ancestors(self):
        self.assertEqual(
            self.tree.ancestors("app.example.com"),
            ["app.example.com", "example.com", "com"],
        )

    def test_public_suffix_check(self):
        self.assertTrue(self.tree.is_public_suffix("co.uk"))
        self.assertFalse(self.tree.is_public_suffix("example.co.uk"))


if __name__ == "__main__":
    unittest.main()
