"""End-to-end scenarios.

Each test builds a small document inline, replays it, and asserts on the
resulting per-request decisions.  The four scenarios the brief asks for appear
by name:

* ``test_same_name_on_second_level_domain``      - 二级域同名
* ``test_cross_site_redirect_and_return``        - 跨站重定向后返回
* ``test_delete_narrow_path_keeps_broad``        - 删除较窄路径
* ``test_top_level_site_switch``                 - 顶层站点切换
"""

from __future__ import annotations

import unittest

from cookiejar_review import review
from cookiejar_review.errors import InputError


BASE = {
    "id": "scenario",
    "public_suffixes": ["com", "test"],
}


def names(entries):
    return [entry["name"] for entry in entries]


def codes(entries):
    return {entry["name"]: entry["code"] for entry in entries}


class ScenarioCase(unittest.TestCase):
    def run_doc(self, **overrides):
        raw = dict(BASE)
        raw.update(overrides)
        return review(raw)

    def request(self, report, record_id):
        for entry in report.to_dict()["requests"]:
            if entry["record_id"] == record_id:
                return entry
        raise AssertionError(f"request {record_id} not in report")


class TestSameNameOnSecondLevelDomain(ScenarioCase):
    """Same cookie name, two hosts under one second-level domain."""

    def setUp(self):
        self.report = self.run_doc(
            sites=[{"site": "example", "registrable_domain": "example.com"}],
            sets=[
                {
                    "record_id": "s1",
                    "url": "https://app.example.com/login",
                    "at": 10,
                    "cookies": [{"name": "sid", "value": "app", "path": "/"}],
                },
                {
                    "record_id": "s2",
                    "url": "https://shop.example.com/login",
                    "at": 10,
                    "cookies": [{"name": "sid", "value": "shop", "path": "/"}],
                },
                {
                    "record_id": "s3",
                    "url": "https://app.example.com/login",
                    "at": 10,
                    "cookies": [
                        {
                            "name": "sid",
                            "value": "domain",
                            "domain": "example.com",
                            "path": "/",
                        }
                    ],
                },
            ],
            requests=[
                {
                    "record_id": "hit-app",
                    "url": "https://app.example.com/",
                    "at": 100,
                },
                {
                    "record_id": "hit-shop",
                    "url": "https://shop.example.com/",
                    "at": 100,
                },
            ],
        )

    def test_both_host_only_cookies_coexist(self):
        # Three entries with one name, three distinct storage keys.
        stored = [
            m for m in self.report.to_dict()["mutations"] if m["status"] == "stored"
        ]
        self.assertEqual(len(stored), 3)
        keys = {tuple(sorted(m["key"].items())) for m in stored}
        self.assertEqual(len(keys), 3)

    def test_app_host_never_sees_the_shop_cookie(self):
        hit = self.request(self.report, "hit-app")
        values = {e["name"]: e["value"] for e in hit["sendable"]}
        self.assertEqual(values["sid"], "domain")  # domain cookie outranks by path/creation
        self.assertNotIn("shop", values.values())

    def test_sibling_host_gets_its_own_and_the_domain_cookie(self):
        hit = self.request(self.report, "hit-shop")
        values = sorted(e["value"] for e in hit["sendable"])
        self.assertEqual(values, ["domain", "shop"])

    def test_app_cookie_is_not_a_send_candidate_on_shop(self):
        hit = self.request(self.report, "hit-shop")
        self.assertNotIn("app", [e["value"] for e in hit["sendable"]])


class TestCrossSiteRedirectAndReturn(ScenarioCase):
    """A chain leaves for another site and comes back."""

    def setUp(self):
        self.raw = {
            "policy": {"redirect_strictness": "cross_site"},
            "sites": [
                {"site": "example", "registrable_domain": "example.com"},
                {"site": "other", "registrable_domain": "other.test"},
            ],
            "sets": [
                {
                    "record_id": "seed-lax",
                    "url": "https://app.example.com/",
                    "at": 10,
                    "cookies": [
                        {"name": "lax", "value": "l", "path": "/", "same_site": "lax"}
                    ],
                },
                {
                    "record_id": "seed-none",
                    "url": "https://app.example.com/",
                    "at": 10,
                    "cookies": [
                        {
                            "name": "none",
                            "value": "n",
                            "path": "/",
                            "secure": True,
                            "same_site": "none",
                        }
                    ],
                },
            ],
            "requests": [
                {
                    "record_id": "hop0",
                    "chain_id": "chain",
                    "hop": 0,
                    "url": "https://app.example.com/start",
                    "site": "example",
                    "top_level_site": "example",
                    "top_level_navigation": True,
                    "at": 100,
                    "redirect": {"status": 302, "to": "https://other.test/mid"},
                },
                {
                    "record_id": "hop1",
                    "chain_id": "chain",
                    "hop": 1,
                    "url": "https://other.test/mid",
                    "site": "other",
                    "top_level_site": "example",
                    "top_level_navigation": True,
                    "at": 110,
                    "redirect": {"status": 302, "to": "https://app.example.com/back"},
                },
                {
                    "record_id": "hop2",
                    "chain_id": "chain",
                    "hop": 2,
                    "url": "https://app.example.com/back",
                    "site": "example",
                    "top_level_site": "example",
                    "top_level_navigation": True,
                    "at": 120,
                },
            ],
        }
        self.report = review(self.raw)

    def test_first_hop_is_unrestricted(self):
        hop0 = self.request(self.report, "hop0")
        self.assertIn("lax", names(hop0["sendable"]))
        self.assertIn("none", names(hop0["sendable"]))

    def test_cross_site_hop_sends_nothing(self):
        hop1 = self.request(self.report, "hop1")
        self.assertEqual(hop1["sendable"], [])
        # Both stored cookies are listed, each with its own blocking reason.
        self.assertEqual(
            codes(hop1["blocked"]),
            {"lax": "host_only_scope", "none": "host_only_scope"},
        )

    def test_return_hop_loses_lax(self):
        hop2 = self.request(self.report, "hop2")
        self.assertEqual(names(hop2["sendable"]), ["none"])
        blocked = codes(hop2["blocked"])
        self.assertEqual(blocked["lax"], "redirect_chain_restricted")

    def test_barrier_is_reported(self):
        hop2 = self.request(self.report, "hop2")
        self.assertEqual(hop2["chain_barrier"], 1)


class TestMethodChangeRestriction(ScenarioCase):
    """With the strictest policy a method change alone restricts the chain."""

    def build(self, strictness):
        return review(
            {
                "id": "method",
                "public_suffixes": ["com"],
                "policy": {"redirect_strictness": strictness},
                "sites": [{"site": "example", "registrable_domain": "example.com"}],
                "sets": [
                    {
                        "record_id": "seed",
                        "url": "https://app.example.com/",
                        "at": 10,
                        "cookies": [
                            {"name": "lax", "value": "l", "path": "/", "same_site": "lax"}
                        ],
                    }
                ],
                "requests": [
                    {
                        "record_id": "h0",
                        "chain_id": "c",
                        "hop": 0,
                        "url": "https://app.example.com/form",
                        "method": "POST",
                        "site": "example",
                        "top_level_site": "example",
                        "top_level_navigation": True,
                        "at": 100,
                        "redirect": {"status": 303, "to": "https://app.example.com/done"},
                    },
                    {
                        "record_id": "h1",
                        "chain_id": "c",
                        "hop": 1,
                        "url": "https://app.example.com/done",
                        "method": "GET",
                        "site": "example",
                        "top_level_site": "example",
                        "top_level_navigation": True,
                        "at": 110,
                    },
                ],
            }
        )

    def test_strict_policy_restricts_after_method_change(self):
        report = self.build("cross_site_and_method")
        hop1 = self.request(report, "h1")
        self.assertEqual(names(hop1["sendable"]), [])
        self.assertEqual(codes(hop1["blocked"])["lax"], "redirect_chain_restricted")

    def test_cross_site_only_policy_ignores_method_change(self):
        report = self.build("cross_site")
        hop1 = self.request(report, "h1")
        self.assertEqual(names(hop1["sendable"]), ["lax"])

    def test_none_policy_never_restricts(self):
        report = self.build("none")
        hop1 = self.request(report, "h1")
        self.assertEqual(names(hop1["sendable"]), ["lax"])


class TestDeleteNarrowPathKeepsBroad(ScenarioCase):
    """Deleting /app/settings must leave /app untouched."""

    def setUp(self):
        self.report = self.run_doc(
            sites=[{"site": "example", "registrable_domain": "example.com"}],
            sets=[
                {
                    "record_id": "seed-broad",
                    "url": "https://app.example.com/app/x",
                    "at": 10,
                    "cookies": [{"name": "prefs", "value": "broad", "path": "/app"}],
                },
                {
                    "record_id": "seed-narrow",
                    "url": "https://app.example.com/app/settings/x",
                    "at": 10,
                    "cookies": [
                        {
                            "name": "prefs",
                            "value": "narrow",
                            "path": "/app/settings",
                        }
                    ],
                },
            ],
            requests=[
                {
                    "record_id": "del-narrow",
                    "url": "https://app.example.com/app/settings/page",
                    "at": 100,
                    "cookies": [{"name": "prefs", "delete": True, "path": "/app/settings"}],
                },
                {
                    "record_id": "after",
                    "url": "https://app.example.com/app/page",
                    "at": 110,
                },
            ],
        )

    def test_narrow_entry_removed_and_broad_kept(self):
        delete_outcome = [
            m
            for m in self.report.to_dict()["mutations"]
            if m["record_id"] == "del-narrow"
        ][0]
        self.assertEqual(delete_outcome["status"], "deleted")
        self.assertEqual(delete_outcome["key"]["path"], "/app/settings")

    def test_request_after_deletion_still_has_broad(self):
        after = self.request(self.report, "after")
        self.assertEqual([(e["name"], e["value"]) for e in after["sendable"]], [("prefs", "broad")])

    def test_deletion_never_deletes_by_name_alone(self):
        # The broad cookie shares the name but not the key; it must survive.
        jars = self.request(self.report, "after")["jar_after"]
        self.assertEqual([c["path"] for c in jars], ["/app"])


class TestTopLevelSiteSwitch(ScenarioCase):
    """A partitioned cookie follows its top-level site partition."""

    def setUp(self):
        self.report = self.run_doc(
            sites=[
                {"site": "example", "registrable_domain": "example.com"},
                {"site": "other", "registrable_domain": "other.test"},
                {"site": "tracker", "registrable_domain": "tracker.test"},
            ],
            sets=[
                {
                    "record_id": "seed-partition",
                    "url": "https://tracker.test/px",
                    "at": 10,
                    "cookies": [
                        {
                            "name": "trk",
                            "value": "p",
                            "path": "/",
                            "secure": True,
                            "same_site": "none",
                            "partitioned": True,
                            "partition": "example",
                        }
                    ],
                }
            ],
            requests=[
                {
                    "record_id": "same-partition",
                    "url": "https://tracker.test/px",
                    "site": "tracker",
                    "top_level_site": "example",
                    "at": 100,
                },
                {
                    "record_id": "other-partition",
                    "url": "https://tracker.test/px",
                    "site": "tracker",
                    "top_level_site": "other",
                    "at": 110,
                },
            ],
        )

    def test_visible_inside_its_partition(self):
        hit = self.request(self.report, "same-partition")
        self.assertEqual(names(hit["sendable"]), ["trk"])

    def test_hidden_after_top_level_site_switch(self):
        hit = self.request(self.report, "other-partition")
        self.assertEqual(hit["sendable"], [])
        self.assertEqual(codes(hit["blocked"])["trk"], "partition_mismatch")


class TestStoreVersusSendSeparation(ScenarioCase):
    """A cookie can be stored fine yet never sent, and vice versa."""

    def test_secure_cookie_stored_but_not_sent_over_http(self):
        report = self.run_doc(
            sites=[{"site": "example", "registrable_domain": "example.com"}],
            sets=[
                {
                    "record_id": "seed",
                    "url": "https://app.example.com/",
                    "at": 10,
                    "cookies": [
                        {"name": "s", "value": "v", "path": "/", "secure": True}
                    ],
                }
            ],
            requests=[
                {"record_id": "http", "url": "http://app.example.com/", "at": 100},
                {"record_id": "https", "url": "https://app.example.com/", "at": 100},
            ],
        )
        mutations = report.to_dict()["mutations"]
        self.assertEqual(mutations[0]["status"], "stored")
        self.assertEqual(codes(self.request(report, "http")["blocked"])["s"], "secure_requires_https")
        self.assertEqual(names(self.request(report, "https")["sendable"]), ["s"])

    def test_none_without_secure_never_reaches_the_jar(self):
        report = self.run_doc(
            sites=[{"site": "example", "registrable_domain": "example.com"}],
            sets=[
                {
                    "record_id": "seed",
                    "url": "https://app.example.com/",
                    "at": 10,
                    "cookies": [{"name": "n", "value": "v", "same_site": "none"}],
                }
            ],
            requests=[{"record_id": "r", "url": "https://app.example.com/", "at": 100}],
        )
        mutation = report.to_dict()["mutations"][0]
        self.assertEqual(mutation["status"], "rejected")
        self.assertIn("samesite_none_without_secure", mutation["reason"])
        self.assertEqual(self.request(report, "r")["sendable"], [])

    def test_set_cookie_on_post_is_ignored(self):
        report = self.run_doc(
            sites=[{"site": "example", "registrable_domain": "example.com"}],
            requests=[
                {
                    "record_id": "post",
                    "url": "https://app.example.com/",
                    "method": "POST",
                    "at": 10,
                    "cookies": [{"name": "p", "value": "v", "path": "/"}],
                }
            ],
        )
        mutation = report.to_dict()["mutations"][0]
        self.assertEqual(mutation["status"], "rejected")
        self.assertIn("set_method_ignored", mutation["reason"])

    def test_response_cookie_not_sent_on_the_request_that_set_it(self):
        report = self.run_doc(
            sites=[{"site": "example", "registrable_domain": "example.com"}],
            requests=[
                {
                    "record_id": "first",
                    "url": "https://app.example.com/",
                    "at": 10,
                    "cookies": [{"name": "new", "value": "v", "path": "/"}],
                },
                {"record_id": "second", "url": "https://app.example.com/", "at": 20},
            ],
        )
        self.assertEqual(self.request(report, "first")["sendable"], [])
        self.assertEqual(names(self.request(report, "second")["sendable"]), ["new"])


class TestSendOrdering(ScenarioCase):
    def test_longer_path_first_then_creation_order(self):
        report = self.run_doc(
            sites=[{"site": "example", "registrable_domain": "example.com"}],
            sets=[
                {
                    "record_id": "s1",
                    "url": "https://app.example.com/",
                    "at": 10,
                    "cookies": [{"name": "root", "value": "1", "path": "/"}],
                },
                {
                    "record_id": "s2",
                    "url": "https://app.example.com/app/x",
                    "at": 11,
                    "cookies": [{"name": "deep", "value": "2", "path": "/app"}],
                },
                {
                    "record_id": "s3",
                    "url": "https://app.example.com/app/x",
                    "at": 12,
                    "cookies": [{"name": "deep2", "value": "3", "path": "/app"}],
                },
            ],
            requests=[{"record_id": "r", "url": "https://app.example.com/app/x", "at": 100}],
        )
        hit = self.request(report, "r")
        self.assertEqual(names(hit["sendable"]), ["deep", "deep2", "root"])
        self.assertEqual(hit["cookie_header"], "deep=2; deep2=3; root=1")


class TestExpiry(ScenarioCase):
    def test_max_age_expires_cookie_before_send(self):
        report = self.run_doc(
            sites=[{"site": "example", "registrable_domain": "example.com"}],
            sets=[
                {
                    "record_id": "seed",
                    "url": "https://app.example.com/",
                    "at": 10,
                    "cookies": [
                        {"name": "short", "value": "v", "path": "/", "max_age": 50}
                    ],
                }
            ],
            requests=[{"record_id": "late", "url": "https://app.example.com/", "at": 100}],
        )
        hit = self.request(report, "late")
        self.assertEqual(hit["sendable"], [])
        self.assertEqual(codes(hit["blocked"])["short"], "expired")


class TestExplicitBarrier(ScenarioCase):
    """An explicit chain_barrier in the input overrides the derivation."""

    def test_stated_barrier_is_honoured(self):
        report = self.run_doc(
            sites=[{"site": "example", "registrable_domain": "example.com"}],
            sets=[
                {
                    "record_id": "seed",
                    "url": "https://app.example.com/",
                    "at": 10,
                    "cookies": [
                        {"name": "lax", "value": "l", "path": "/", "same_site": "lax"}
                    ],
                }
            ],
            requests=[
                {
                    "record_id": "h0",
                    "chain_id": "c",
                    "hop": 0,
                    "url": "https://app.example.com/a",
                    "site": "example",
                    "top_level_site": "example",
                    "top_level_navigation": True,
                    "at": 100,
                    "redirect": {"status": 302, "to": "https://app.example.com/b"},
                },
                {
                    "record_id": "h1",
                    "chain_id": "c",
                    "hop": 1,
                    "url": "https://app.example.com/b",
                    "site": "example",
                    "top_level_site": "example",
                    "top_level_navigation": True,
                    "chain_barrier": 1,
                    "at": 110,
                },
            ],
        )
        hop1 = self.request(report, "h1")
        # Same-site throughout, so nothing is derived; the stated barrier wins.
        self.assertEqual(names(hop1["sendable"]), [])
        self.assertEqual(codes(hop1["blocked"])["lax"], "redirect_chain_restricted")


class TestInputValidation(unittest.TestCase):
    def test_sibling_domain_attribute_rejected_but_document_warns(self):
        report = review(
            {
                "id": "bad-domain",
                "public_suffixes": ["com"],
                "sites": [{"site": "example"}],
                "sets": [
                    {
                        "record_id": "seed",
                        "url": "https://app.example.com/",
                        "at": 1,
                        "cookies": [{"name": "x", "value": "v", "domain": "shop.example.com"}],
                    }
                ],
            }
        )
        mutation = report.to_dict()["mutations"][0]
        self.assertEqual(mutation["status"], "rejected")
        self.assertIn("domain_not_ancestor", mutation["reason"])

    def test_too_many_requests_rejected(self):
        raw = dict(BASE)
        raw["requests"] = [
            {"record_id": f"r{i}", "url": "https://app.example.com/"} for i in range(9)
        ]
        with self.assertRaises(InputError) as ctx:
            review(raw)
        self.assertIn("至多 8 条", str(ctx.exception))

    def test_too_many_cookie_changes_rejected(self):
        raw = dict(BASE)
        raw["sets"] = [
            {
                "record_id": f"s{i}",
                "url": "https://app.example.com/",
                "cookies": [{"name": f"c{i}", "value": "v"}],
            }
            for i in range(11)
        ]
        with self.assertRaises(InputError) as ctx:
            review(raw)
        self.assertIn("至多 10 条", str(ctx.exception))

    def test_too_many_hops_rejected(self):
        raw = dict(BASE)
        raw["requests"] = [
            {
                "record_id": f"r{i}",
                "chain_id": "c",
                "hop": i,
                "url": "https://app.example.com/",
            }
            for i in range(5)
        ]
        with self.assertRaises(InputError) as ctx:
            review(raw)
        self.assertIn("至多 4 跳", str(ctx.exception))

    def test_insecure_flag_contradicting_url_rejected(self):
        raw = dict(BASE)
        raw["requests"] = [
            {
                "record_id": "r",
                "url": "https://app.example.com/",
                "secure": False,
            }
        ]
        with self.assertRaises(InputError):
            review(raw)

    def test_relative_url_rejected(self):
        raw = dict(BASE)
        raw["requests"] = [{"record_id": "r", "url": "/relative"}]
        with self.assertRaises(InputError):
            review(raw)

    def test_non_contiguous_hops_rejected(self):
        raw = dict(BASE)
        raw["requests"] = [
            {"record_id": "a", "chain_id": "c", "hop": 0, "url": "https://a.com/"},
            {"record_id": "b", "chain_id": "c", "hop": 2, "url": "https://a.com/"},
        ]
        with self.assertRaises(InputError):
            review(raw)


if __name__ == "__main__":
    unittest.main()
