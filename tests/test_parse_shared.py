"""Offline unit tests for PURL normalization and direct vs. transitive depth classification."""

import os
import sys
import unittest

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT_DIR, "scripts"))

from check_root_q2 import parse_osv_by_version
from parse_shared import depth_role, parse_purl


class TestParseShared(unittest.TestCase):
    def test_parse_purl_scoped_npm(self):
        eco, name, ver = parse_purl("pkg:npm/%40fastify/error@4.3.0")
        self.assertEqual((eco, name, ver), ("npm", "@fastify/error", "4.3.0"))

    def test_parse_purl_pypi_pep503(self):
        eco, name, ver = parse_purl("pkg:pypi/Markup_Safe@3.0.4")
        self.assertEqual((eco, name, ver), ("pypi", "markup-safe", "3.0.4"))

    def test_parse_purl_golang_with_qualifier(self):
        eco, name, ver = parse_purl(
            "pkg:golang/golang.org/x/net@v0.60.0?package-id=abc123"
        )
        self.assertEqual((eco, name, ver), ("golang", "golang.org/x/net", "v0.60.0"))

    def test_depth_role_classification(self):
        self.assertEqual(depth_role(2, 0), "direct_only")
        self.assertEqual(depth_role(0, 3), "transitive_only")
        self.assertEqual(depth_role(1, 2), "mixed")

    def test_parse_osv_by_version_filters_clean_versions(self):
        parsed = parse_osv_by_version("10.2.6:GHSA-c859,GHSA-g3hv;11.0.12:")
        self.assertEqual(parsed, {"10.2.6": ["GHSA-c859", "GHSA-g3hv"]})


if __name__ == "__main__":
    unittest.main()
