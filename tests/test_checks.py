"""Unit tests for each independent check function.

These tests deliberately call the checks one at a time with plain values; no
jar and no document are needed, which is exactly the property the checks are
supposed to have.
"""

from __future__ import annotations

import unittest

from cookiejar_review.checks import (
    check_chain_barrier,
    check_cookie_name,
    check_cookie_value,
    check_deletion_scope,
    check_domain_attribute,
    check_domain_scope,
    check_expiry,
    check_host_prefix,
    check_host_prefix_path,
    check_http_only_script,
    check_max_age_precedence,
    check_partition,
    check_partitioned_requires_secure,
    check_path_scope,
    check_public_suffix,
    check_samesite,
    check_samesite_none_requires_secure,
    check_secure_prefix,
    check_secure_set_origin,
    check_secure_transport,
    check_set_origin,
    check_samesite_token,
    deletion_target_key,
    find_deletion_matches,
)
from cookiejar_review.context import RequestContext
from cookiejar_review.cookies import Cookie
from cookiejar_review.rules import DomainTree


TREE = DomainTree(
    public_suffixes=["com", "test", "co.uk", "uk"],
    domain_parents={
        "app.example.com": "example.com",
        "shop.example.com": "example.com",
        "example.com": "com",
        "com": None,
    },
)


def make_cookie(**overrides) -> Cookie:
    defaults = dict(
        name="sid",
        value="v",
        domain="app.example.com",
        path="/app",
        host_only=True,
        secure=True,
        http_only=False,
        same_site="lax",
        partition=None,
        creation=1,
        expires_at=None,
    )
    defaults.update(overrides)
    return Cookie(**defaults)


def make_ctx(**overrides) -> RequestContext:
    defaults = dict(
        record_id="r",
        chain_id="c",
        hop_index=0,
        method="GET",
        host="app.example.com",
        path="/app/x",
        secure=True,
        site="example",
        top_level_site="example",
        top_level_navigation=True,
        at=100,
    )
    defaults.update(overrides)
    return RequestContext(**defaults)


class TestSetSideChecks(unittest.TestCase):
    def test_get_and_head_may_set(self):
        self.assertTrue(check_set_origin("GET"))
        self.assertTrue(check_set_origin("head"))

    def test_post_may_not_set(self):
        decision = check_set_origin("POST")
        self.assertFalse(decision)
        self.assertEqual(decision.code, "set_method_ignored")

    def test_domain_must_be_ancestor(self):
        self.assertTrue(check_domain_attribute("app.example.com", "example.com", TREE))
        self.assertTrue(check_domain_attribute("app.example.com", "app.example.com", TREE))

    def test_sibling_domain_is_rejected(self):
        decision = check_domain_attribute("app.example.com", "shop.example.com", TREE)
        self.assertFalse(decision)
        self.assertEqual(decision.code, "domain_not_ancestor")

    def test_unrelated_domain_is_rejected(self):
        self.assertFalse(check_domain_attribute("app.example.com", "other.test", TREE))

    def test_public_suffix_domain_is_rejected(self):
        self.assertFalse(check_public_suffix("com", TREE))
        self.assertTrue(check_public_suffix("example.com", TREE))

    def test_samesite_none_requires_secure(self):
        self.assertFalse(check_samesite_none_requires_secure("none", False))
        self.assertTrue(check_samesite_none_requires_secure("none", True))
        self.assertTrue(check_samesite_none_requires_secure("lax", False))

    def test_secure_prefix(self):
        self.assertFalse(check_secure_prefix("__Secure-token", False))
        self.assertTrue(check_secure_prefix("__Secure-token", True))
        self.assertTrue(check_secure_prefix("token", False))

    def test_host_prefix_requires_secure_and_host_only(self):
        self.assertFalse(check_host_prefix("__Host-x", False, False))
        self.assertFalse(check_host_prefix("__Host-x", True, True))
        self.assertTrue(check_host_prefix("__Host-x", True, False))

    def test_host_prefix_requires_root_path(self):
        self.assertFalse(check_host_prefix_path("__Host-x", "/app"))
        self.assertFalse(check_host_prefix_path("__Host-x", None))
        self.assertTrue(check_host_prefix_path("__Host-x", "/"))

    def test_partitioned_cookie_requires_secure(self):
        self.assertFalse(check_partitioned_requires_secure(True, False))
        self.assertTrue(check_partitioned_requires_secure(True, True))
        self.assertTrue(check_partitioned_requires_secure(False, False))

    def test_max_age_precedence_is_a_note_not_a_rejection(self):
        decision = check_max_age_precedence(60, "Wed, 21 Oct 2015 07:28:00 GMT")
        self.assertTrue(decision)
        self.assertEqual(decision.code, "max_age_wins")

    def test_cookie_value_octets(self):
        self.assertTrue(check_cookie_value("synthetic-1"))
        self.assertFalse(check_cookie_value("bad value"))
        self.assertFalse(check_cookie_value("semi;colon"))

    def test_cookie_name(self):
        self.assertFalse(check_cookie_name(""))
        self.assertFalse(check_cookie_name("a b"))
        self.assertTrue(check_cookie_name("session_id"))

    def test_secure_cookie_cannot_be_planted_over_http(self):
        self.assertFalse(check_secure_set_origin("sid", True, False))
        self.assertTrue(check_secure_set_origin("sid", True, True))
        self.assertTrue(check_secure_set_origin("sid", False, False))


class TestSendSideChecks(unittest.TestCase):
    def test_expiry(self):
        self.assertTrue(check_expiry(make_cookie(), 100))
        self.assertFalse(check_expiry(make_cookie(expires_at=100), 100))
        self.assertTrue(check_expiry(make_cookie(expires_at=101), 100))

    def test_secure_transport(self):
        self.assertFalse(check_secure_transport(make_cookie(secure=True), make_ctx(secure=False)))
        self.assertTrue(check_secure_transport(make_cookie(secure=True), make_ctx(secure=True)))
        self.assertTrue(check_secure_transport(make_cookie(secure=False), make_ctx(secure=False)))

    def test_host_only_never_widens(self):
        cookie = make_cookie(host_only=True, domain="app.example.com")
        self.assertFalse(check_domain_scope(cookie, make_ctx(host="shop.example.com")))
        self.assertTrue(check_domain_scope(cookie, make_ctx(host="app.example.com")))

    def test_domain_cookie_reaches_subdomains(self):
        cookie = make_cookie(host_only=False, domain="example.com")
        self.assertTrue(check_domain_scope(cookie, make_ctx(host="shop.example.com")))
        self.assertFalse(check_domain_scope(cookie, make_ctx(host="other.test")))

    def test_path_scope(self):
        cookie = make_cookie(path="/app")
        self.assertTrue(check_path_scope(cookie, make_ctx(path="/app/x")))
        self.assertFalse(check_path_scope(cookie, make_ctx(path="/apple")))
        self.assertFalse(check_path_scope(cookie, make_ctx(path="/other")))

    def test_samesite_token_is_validated(self):
        self.assertFalse(check_samesite_token(make_cookie(same_site="weird")))
        self.assertTrue(check_samesite_token(make_cookie(same_site="lax")))

    def test_samesite_only_applies_cross_site(self):
        for attribute in ("strict", "lax", "none"):
            decision = check_samesite(
                make_cookie(same_site=attribute),
                make_ctx(site="example", top_level_site="example"),
                chain_restricted=True,
            )
            self.assertTrue(decision, attribute)

    def test_strict_blocked_cross_site(self):
        decision = check_samesite(
            make_cookie(same_site="strict"),
            make_ctx(site="other", top_level_site="example", top_level_navigation=True),
            chain_restricted=False,
        )
        self.assertFalse(decision)
        self.assertEqual(decision.code, "samesite_strict_blocked")

    def test_lax_allows_top_level_get(self):
        decision = check_samesite(
            make_cookie(same_site="lax"),
            make_ctx(
                site="other", top_level_site="example", method="GET", top_level_navigation=True
            ),
            chain_restricted=False,
        )
        self.assertTrue(decision)

    def test_lax_blocked_on_post(self):
        decision = check_samesite(
            make_cookie(same_site="lax"),
            make_ctx(
                site="other", top_level_site="example", method="POST", top_level_navigation=True
            ),
            chain_restricted=False,
        )
        self.assertFalse(decision)

    def test_lax_blocked_when_not_top_level(self):
        decision = check_samesite(
            make_cookie(same_site="lax"),
            make_ctx(
                site="other", top_level_site="example", method="GET", top_level_navigation=False
            ),
            chain_restricted=False,
        )
        self.assertFalse(decision)

    def test_lax_blocked_when_chain_restricted(self):
        decision = check_samesite(
            make_cookie(same_site="lax"),
            make_ctx(
                site="other", top_level_site="example", method="GET", top_level_navigation=True
            ),
            chain_restricted=True,
        )
        self.assertFalse(decision)

    def test_samesite_can_be_disabled_by_policy(self):
        decision = check_samesite(
            make_cookie(same_site="strict"),
            make_ctx(site="other", top_level_site="example"),
            chain_restricted=False,
            enforce=False,
        )
        self.assertTrue(decision)
        self.assertEqual(decision.code, "samesite_enforcement_off")

    def test_chain_barrier(self):
        cookie = make_cookie(same_site="lax")
        self.assertTrue(check_chain_barrier(cookie, make_ctx(hop_index=1), 2))
        self.assertFalse(check_chain_barrier(cookie, make_ctx(hop_index=2), 2))
        self.assertTrue(check_chain_barrier(make_cookie(same_site="none"), make_ctx(hop_index=3), 2))
        self.assertTrue(check_chain_barrier(cookie, make_ctx(hop_index=3), None))

    def test_partition(self):
        partitioned = make_cookie(partition="example")
        self.assertTrue(check_partition(partitioned, make_ctx(top_level_site="example")))
        decision = check_partition(partitioned, make_ctx(top_level_site="other"))
        self.assertFalse(decision)
        self.assertEqual(decision.code, "partition_mismatch")
        self.assertTrue(check_partition(make_cookie(partition=None), make_ctx(top_level_site="other")))

    def test_http_only_blocks_script(self):
        self.assertFalse(check_http_only_script(make_cookie(http_only=True), True))
        self.assertTrue(check_http_only_script(make_cookie(http_only=True), False))


class TestDeletionChecks(unittest.TestCase):
    def test_deletion_scope_validated_like_a_set(self):
        self.assertFalse(check_deletion_scope("app.example.com", "other.test", "/", TREE))
        self.assertTrue(check_deletion_scope("app.example.com", "example.com", "/app", TREE))

    def test_target_key_uses_full_storage_key(self):
        key = deletion_target_key("sid", None, "app.example.com", "/app", None)
        self.assertEqual(key, ("sid", "app.example.com", "/app", ""))

    def test_target_key_defaults_to_request_path_directory(self):
        key = deletion_target_key("sid", None, "app.example.com", None, None)
        self.assertEqual(key, ("sid", "app.example.com", "/", ""))

    def test_target_key_includes_partition(self):
        key = deletion_target_key("trk", None, "tracker.test", "/", "example")
        self.assertEqual(key, ("trk", "tracker.test", "/", "example"))

    def test_find_matches_separates_exact_from_same_name(self):
        broad = make_cookie(path="/app", value="broad")
        narrow = make_cookie(path="/app/settings", value="narrow")
        exact, partial = find_deletion_matches(
            [broad, narrow], ("sid", "app.example.com", "/app", "")
        )
        self.assertEqual(exact, [broad])
        self.assertEqual(partial, [narrow])


if __name__ == "__main__":
    unittest.main()
