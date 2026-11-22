#!/usr/bin/env python3

import unittest

from config import config
from asfframework import VppAsfTestCase, VppTestRunner


class TestMactime(VppAsfTestCase):
    """Mactime Unit Test Cases"""

    @classmethod
    def setUpClass(cls):
        super(TestMactime, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(TestMactime, cls).tearDownClass()

    def setUp(self):
        super(TestMactime, self).setUp()

    def tearDown(self):
        super(TestMactime, self).tearDown()

    def test_mactime_range_unittest(self):
        """Time Range Test"""
        error = self.vapi.cli("test time-range")

        if error:
            self.logger.critical(error)
        self.assertNotIn("FAILED", error)

    def test_mactime_cli(self):
        """mactime add and del commands"""
        mac = "00:de:ad:be:ef:0%u"

        def add(n, args):
            self.vapi.cli("mactime add %s %s" % (mac % n, args))

        def assert_fails(cmd):
            self.assertNotEqual(self.vapi.cli_return_response(cmd).retval, 0, cmd)

        add(1, "allow name always")
        add(2, "drop range mon-fri/09:00-17:00 name office")
        add(
            3,
            "allow-quota range sat/08:00-20:00 range sun/08:00-20:00 "
            "quota 500M name guest",
        )
        reply = self.vapi.cli("show mactime detail")
        self.assertIn("Rule: allow,", reply)
        self.assertIn("Rule: drop,", reply)
        self.assertIn("Rule: allow-quota,", reply)
        self.assertIn("500.000M", reply)
        # five ranges of the office rule and two of the guest rule
        self.assertEqual(reply.count("  Range 0:"), 2)
        self.assertEqual(reply.count("  Range 1:"), 2)
        self.assertEqual(reply.count("  Range 4:"), 1)
        self.assertNotIn("  Range 5:", reply)

        # adding an address again replaces its rule
        add(2, "allow name office-open")
        reply = self.vapi.cli("show mactime detail")
        self.assertIn("Name: office-open", reply)
        self.assertNotIn("Rule: drop,", reply)
        self.assertNotIn("  Range 4:", reply)

        # without a name the device is named after its address
        add(2, "allow")
        reply = self.vapi.cli("show mactime detail")
        self.assertIn("Name: mac %s" % (mac % 2), reply)
        self.assertNotIn("office-open", reply)

        for args in (
            "",
            "allow drop",
            "allow-quota",
            "allow-quota range mon/09:00-17:00",
            "allow quota 5M",
            "drop range mon/09:00-17:00 quota 5M",
            "allow range mon/17:00-09:00",
            "allow name " + "n" * 64,
        ):
            assert_fails("mactime add %s %s" % (mac % 4, args))
        self.assertNotIn(mac % 4, self.vapi.cli("show mactime"))

        for n in (1, 2, 3):
            self.vapi.cli("mactime del %s" % (mac % n))
        assert_fails("mactime del %s" % (mac % 1))

    @unittest.skipUnless(config.gcov, "part of code coverage tests")
    def test_mactime_unittest(self):
        """Mactime Plugin Code Coverage Test"""

        def ranges(first, last):
            """00:00-23:59 of the days first to last of the week"""
            return [
                {"start": day * 86400, "end": day * 86400 + 86340}
                for day in range(first, last + 1)
            ]

        def enable(on):
            return lambda: self.vapi.mactime_enable_disable(
                sw_if_index=1, enable_disable=on
            )

        def add(name, mac, days=(), **rule):
            def call():
                self.vapi.mactime_add_del_range(
                    device_name=name,
                    mac_address=mac,
                    count=len(days),
                    ranges=list(days),
                    **rule,
                )

            return call

        def delete_unknown():
            with self.vapi.assert_negative_api_retval():
                add("sallow", "00:d0:2d:5e:86:85", is_add=False, allow=True)()

        cmds = [
            "loopback create",
            "mactime enable-disable disable",
            "mactime enable-disable loop0",
            "mactime enable-disable loop0 disable",
            "mactime enable-disable sw_if_index 9999",
            enable(True),
            enable(False),
            enable(True),
            "set interface state loop0 up",
            "clear mactime",
            "set ip neighbor loop0 192.168.1.1 00:d0:2d:5e:86:85",
            delete_unknown,
            add("sallow", "00:d0:2d:5e:86:85", allow=True),
            add("sallow", "00:d0:2d:5e:86:85", is_add=False, allow=True),
            add("sallow", "00:d0:2d:5e:86:85", allow=True),
            add("sblock", "01:00:5e:7f:ff:fa", drop=True),
            add("ddrop", "c8:bc:c8:5a:ba:f3", ranges(0, 6), drop=True),
            add("dallow", "c8:bc:c8:5a:ba:f4", ranges(0, 6), allow=True),
            add("multi", "c8:bc:c8:f0:f0:f0", ranges(0, 6), allow=True),
            add("", "01:00:5e:7f:f0:f0", allow=True),
            "packet-generator new {\n"
            " name allow\n"
            " limit 15\n"
            " size 128-128\n"
            " interface loop0\n"
            " node ethernet-input\n"
            " data {\n"
            "   IP6: 00:d0:2d:5e:86:85 -> 00:0d:ea:d0:00:00\n"
            "   ICMP: db00::1 -> db00::2\n"
            "   incrementing 30\n"
            "   }\n",
            "}\n",
            "packet-generator new {\n"
            " name deny\n"
            " limit 15\n"
            " size 128-128\n"
            " interface loop0\n"
            " node ethernet-input\n"
            " data {\n"
            "   IP6: 01:00:5e:7f:ff:fa -> 00:0d:ea:d0:00:00\n"
            "   ICMP: db00::1 -> db00::2\n"
            "   incrementing 30\n"
            "   }\n",
            "}\n",
            "packet-generator new {\n"
            " name ddrop\n"
            " limit 15\n"
            " size 128-128\n"
            " interface loop0\n"
            " node ethernet-input\n"
            " data {\n"
            "   IP6: c8:bc:c8:5a:ba:f3 -> 00:0d:ea:d0:00:00\n"
            "   ICMP: db00::1 -> db00::2\n"
            "   incrementing 30\n"
            "   }\n",
            "}\n",
            "packet-generator new {\n"
            " name dallow\n"
            " limit 15\n"
            " size 128-128\n"
            " interface loop0\n"
            " node ethernet-input\n"
            " data {\n"
            "   IP6: c8:bc:c8:5a:ba:f4 -> 00:0d:ea:d0:00:00\n"
            "   ICMP: db00::1 -> db00::2\n"
            "   incrementing 30\n"
            "   }\n"
            "}\n"
            "packet-generator new {\n"
            " name makeentry\n"
            " limit 15\n"
            " size 128-128\n"
            " interface loop0\n"
            " node ethernet-input\n"
            " data {\n"
            "   IP6: c8:bc:c8:5a:b0:0b -> 00:0d:ea:d0:00:00\n"
            "   ICMP: db00::1 -> db00::2\n"
            "   incrementing 30\n"
            "   }\n"
            "}\n"
            "packet-generator new {\n"
            " name tx\n"
            " limit 15\n"
            " size 128-128\n"
            " interface local0\n"
            " tx-interface loop0\n"
            " node loop0-output\n"
            " data {\n"
            "   hex 0x01005e7ffffa000dead000000800"
            "0102030405060708090a0b0c0d0e0f0102030405\n"
            "   }\n"
            "}\n"
            "trace add pg-input 2",
            "pa en",
            "show mactime verbose 2",
            "show trace",
            "show error",
        ]

        for cmd in cmds:
            if callable(cmd):
                cmd()
                continue
            r = self.vapi.cli_return_response(cmd)
            if r.retval != 0:
                if hasattr(r, "reply"):
                    self.logger.info(cmd + " FAIL reply " + r.reply)
                else:
                    self.logger.info(cmd + " FAIL retval " + str(r.retval))


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
