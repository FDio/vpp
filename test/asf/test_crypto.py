#!/usr/bin/env python3

import unittest
import json

from config import config
from crypto_fips import require_fips_crypto, require_fips_esp

from vpp_papi_provider import CliFailedCommandError

from asfframework import VppAsfTestCase, VppTestRunner


class TestCrypto(VppAsfTestCase):
    """Crypto Test Case"""

    # Performance CLI commands can exceed the default 5 second API timeout
    # on loaded ARM workers.
    vapi_response_timeout = 20

    @classmethod
    def setUpClass(cls):
        super(TestCrypto, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(TestCrypto, cls).tearDownClass()

    def test_crypto(self):
        """Crypto Unit Tests"""
        error = self.vapi.cli("test crypto quiet")

        if error:
            self.logger.critical(error)
        self.assertEqual("OK", error.strip())

    def test_crypto_fips_capabilities(self) -> None:
        """FIPS capability reporting and strict command parsing."""
        capabilities = json.loads(self.vapi.cli("test crypto fips"))
        self.assertIsInstance(capabilities["enabled"], bool)
        self.assertEqual(
            capabilities["build_non_fips_components"], config.build_non_fips_components
        )
        self.assertTrue(capabilities["ciphers"]["AES-128-GCM"])
        self.assertTrue(capabilities["digests"]["SHA256"])
        if capabilities["enabled"] or not capabilities["build_non_fips_components"]:
            self.assertFalse(capabilities["digests"]["MD5"])
            self.assertFalse(capabilities["ciphers"]["CHACHA20-POLY1305"])
        with self.assertRaises(CliFailedCommandError):
            self.vapi.cli("test crypto fips invalid")

    def test_crypto_build_profile(self) -> None:
        """Only the explicit compatibility profile enables primitive skips."""
        md5_esp = {
            "scapy-crypto": "AES-CBC",
            "key": bytes(16),
            "scapy-integ": "HMAC-MD5-96",
        }
        if not config.build_non_fips_components:
            with self.assertRaises(unittest.SkipTest):
                require_fips_crypto(self, digest="MD5")
            with self.assertRaises(unittest.SkipTest):
                require_fips_esp(self, md5_esp)
        else:
            try:
                require_fips_crypto(self, digest="MD5")
                require_fips_esp(self, md5_esp)
            except unittest.SkipTest as error:
                self.fail(f"The default build must not add crypto skips: {error}")

    def test_crypto_leak(self):
        """Crypto ctx key_data ADD/REMOVE accounting regression"""
        output = self.vapi.cli("test crypto leak")
        if output:
            self.logger.info(output)
        self.assertNotIn("FAIL", output)
        self.assertIn("OK", output)

    def test_crypto_perf(self):
        """Crypto+HMAC Performance Tests"""

        algorithms = [
            "aes-128-cbc-sha1-160",
            "aes-128-ctr-sha1-160",
        ]
        buffer_sizes = [64, 1024, 2048]

        for alg in algorithms:
            for buf_size in buffer_sizes:
                cmd = f"test crypto perf {alg} buffers 512 rounds 200 buffer-size {buf_size}"
                error = self.vapi.cli(cmd)
                if error:
                    self.logger.critical(error)
                self.assertNotIn("FAIL", error)


class TestCryptoWorker(TestCrypto):
    """Crypto Test Case (worker thread)"""

    vpp_worker_count = 1

    # Opt-in allowlist: only tests named here run under the worker variant.
    # New tests added to TestCrypto are skipped here by default; add them
    # explicitly if they should also run with workers.
    worker_tests = {"test_crypto_leak"}

    def setUp(self):
        if self._testMethodName not in self.worker_tests:
            self.skipTest("not in worker_tests allowlist")
        super().setUp()


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
