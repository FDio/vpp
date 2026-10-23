#!/usr/bin/env python3

import os
import subprocess
import sys
import tempfile
import unittest
from io import StringIO
from vppapigen import VPPAPI, Option, ParseError, Union, foldup_crcs, global_types
import vppapigen

# TODO
# - test parsing of options, typedefs, enums, defines
# - test JSON, C output


class TestVersion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parser = VPPAPI()

    def test_version(self):
        version_string = 'option version = "1.0.0";'
        r = self.parser.parse_string(version_string)
        self.assertTrue(isinstance(r[0], Option))


class TestDependencies(unittest.TestCase):
    def test_no_imports(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            input_file = os.path.join(tmpdir, "input.api")
            dependency_file = os.path.join(tmpdir, "output.d")
            vppapigen.write_dependencies("output.h", dependency_file, input_file, [])

            with open(dependency_file, encoding="utf8") as f:
                expected = f"output.h: \\\n {input_file}\n"
                self.assertEqual(f.read(), expected)

    def test_imports_of_imports(self):
        files = {
            "a.api": 'import "b.api"; autoreply define a { vl_api_c_t c; };',
            "b.api": 'import "c.api";',
            "c.api": "typedef c { u32 x; };",
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            for name, text in files.items():
                with open(os.path.join(tmpdir, name), "w", encoding="utf8") as f:
                    f.write(text)
            dependency_file = os.path.join(tmpdir, "a.d")
            subprocess.run(
                [sys.executable, vppapigen.__file__, "--includedir", tmpdir]
                + ["--input", os.path.join(tmpdir, "a.api"), "--outputdir", tmpdir]
                + ["--output", os.path.join(tmpdir, "a.h"), "C"]
                + ["-MF", dependency_file],
                check=True,
            )

            with open(dependency_file, encoding="utf8") as f:
                dependencies = f.read()
            for name in files:
                self.assertIn(os.path.join(tmpdir, name), dependencies)


class TestOutputPlugins(unittest.TestCase):
    def test_generate_and_reload(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            input_file = os.path.join(tmpdir, "output.api")
            with open(input_file, "w", encoding="utf8") as f:
                f.write(
                    "autoreply define output_probe { u32 client_index; u32 context; };"
                )
            for backend in ("JSON", "C"):
                previous = None
                for _ in range(2):
                    with self.subTest(backend=backend):
                        output = StringIO()
                        self.assertEqual(
                            vppapigen.run_vppapigen(
                                input_file=input_file,
                                output=output,
                                output_module=backend,
                                outputdir=tmpdir,
                            ),
                            0,
                        )
                        self.assertIn("output_probe", output.getvalue())
                        if previous is not None:
                            self.assertIs(sys.modules[backend], previous)
                        previous = sys.modules[backend]


class TestUnion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parser = VPPAPI()

    def test_union(self):
        test_string = """
        union foo_union {
        u32 a;
        u8 b;
        };
        """
        r = self.parser.parse_string(test_string)
        self.assertTrue(isinstance(r[0], Union))

    def test_union_vla(self):
        test_string = """
        union foo_union_vla {
        u32 a;
        u8 b[a];
        };
        autoreply define foo {
        vl_api_foo_union_vla_t v;
        };
        """
        r = self.parser.parse_string(test_string)
        self.assertTrue(isinstance(r[0], Union))
        self.assertTrue(r[0].vla)
        s = self.parser.process(r)

        test_string2 = """
        union foo_union_vla2 {
        u32 a;
        u8 b[a];
        u32 c;
        };
        autoreply define foo2 {
        vl_api_foo_union_vla2_t v;
        };
        """
        self.assertRaises(ValueError, self.parser.parse_string, test_string2)

        test_string3 = """
        union foo_union_vla3 {
        u32 a;
        u8 b[a];
        };
        autoreply define foo3 {
        vl_api_foo_union_vla3_t v;
        u32 x;
        };
        """
        self.assertRaises(ValueError, self.parser.parse_string, test_string3)


class TestTypedef(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parser = VPPAPI()

    def test_duplicatetype(self):
        test_string = """
        typedef foo1 { u8 dummy; };
        typedef foo1 { u8 dummy; };
        """
        self.assertRaises(KeyError, self.parser.parse_string, test_string)


class TestTypeFormat(unittest.TestCase):
    types = """
    enum af : u8 { AF_A = 0, AF_B = 1, };
    typedef u8 a4[4] [text="dec8-dot", json="dec8-dot"];
    typedef u8 a16[16] [text="ip6", json="ip6"];
    union au {
      vl_api_a4_t a[case=AF_A];
      vl_api_a16_t b[case=AF_B];
    };
    typedef addr {
      option text = "{un}";
      option json = "{un}";
      vl_api_af_t af;
      vl_api_au_t un[discriminator=af];
    };
    """

    @classmethod
    def setUpClass(cls):
        cls.parser = VPPAPI()

    def parse(self, test_string):
        vppapigen.global_types.clear()
        return self.parser.parse_string(test_string)

    def rejects(self, test_string):
        with self.assertRaises(ValueError, msg=test_string):
            self.parse(self.types + test_string)

    def template(self, fmt, template, fields):
        return 'typedef t {{ option {} = "{}"; {} }};'.format(fmt, template, fields)

    def test_options(self):
        r = self.parse(self.types + """
            typedef u8 m[6] [text="hex16-dot|hex8-colon", json="hex8-colon|hex16-dot"];
            typedef u8 esi[10] [text="hex8-colon", json="hex8-colon"];
            typedef u8 octets[3] [json="dec8-dot"];
            typedef p {
              option json = "[{a}]:{port}/{len}";
              vl_api_addr_t a;
              u16 port;
              u8 len;
            };
            typedef vl_api_p_t q;
            typedef r { option json = "{x}-{y}"; vl_api_q_t x; i32 y; };
            """)
        types = {o.name: o for o in r}
        self.assertEqual(
            types["m"].options,
            {"text": "hex16-dot|hex8-colon", "json": "hex8-colon|hex16-dot"},
        )
        for chars in types["m"].formats.values():
            self.assertTrue({":", "."} <= chars)
        self.assertEqual(types["p"].options, {"json": "[{a}]:{port}/{len}"})
        self.assertNotIn("option", str(types["p"].block).lower())

    def test_range(self):
        self.parse("""
            typedef t {
              u8 a [max=32];
              u16 b [min=1];
              i8 c [min=-10, max=10, default=-1];
              u64 d [min=1, max=100];
            };
            """)
        for field in (
            "u8 a [max=256];",
            "u64 a [max=9007199254740992];",
            "u8 a [min=-1];",
            "u8 a [max=0];",
            "u8 a [min=2, max=1];",
            "u8 a [max=true];",
            "u8 a [max=32, default=33];",
            "i8 a [min=-129];",
            "f64 a [max=1];",
            "bool a [max=1];",
        ):
            self.rejects("typedef t {{ {} }};".format(field))

    def test_crc(self):
        crcs = []
        for option, limit in (
            ("", ""),
            ('option text = "{a}"; option json = "{a}";', "[min=1, max=2]"),
        ):
            r = self.parse(
                "typedef t {{ {} u32 a {}; }}; "
                "autoreply define m {{ vl_api_t_t v; }};".format(option, limit)
            )
            s = self.parser.process(r)
            foldup_crcs(s["Define"])
            crcs.append([d.crc for d in s["Define"]])
        self.assertEqual(crcs[0], crcs[1])

    def test_weektime(self):
        fields = "f64 a; f64 b;"
        self.parse(
            self.types + self.template("text", "{a:weektime}-{b:weektime}", fields)
        )
        for fields, template in (
            ("u32 a;", "{a:weektime}"),
            ("f64 a;", "{a:other}"),
            ("f64 a; f64 b;", "{a:weektime}{b:weektime}"),
            ("f64 a; f64 b;", "{a:weektime}:{b:weektime}"),
            ("f64 a; f64 b;", "{a:weektime}to{b:weektime}"),
        ):
            for fmt in ("text", "json"):
                self.rejects(self.template(fmt, template, fields))

    def test_bad_template(self):
        for fields, template in (
            ("u32 a;", "no field"),
            ("u32 a;", "{b}"),
            ("u32 a;", "{a} {"),
            ("u32 a[2];", "{a}"),
            ("f64 a;", "{a}"),
            ("vl_api_af_t a;", "{a}"),
        ):
            for fmt in ("text", "json"):
                self.rejects(self.template(fmt, template, fields))

    def test_template_must_parse(self):
        for fields, template in (
            ("u32 a; u32 b;", "{a}"),
            ("u32 a; u32 b;", "{a}{b}"),
            ("u32 a; u32 b;", "{a}0{b}"),
            ("u32 a; u32 b;", "{a} {b} {a}"),
            ("vl_api_addr_t a; u16 b;", "{a}:{b}"),
            ("vl_api_a4_t a; u16 b;", "{a}.{b}"),
        ):
            for fmt in ("text", "json"):
                self.rejects(self.template(fmt, template, fields))

    def test_member_without_the_format(self):
        self.rejects(
            'typedef s { option text = "{a}"; u32 a; }; '
            'typedef t { option json = "{s}"; vl_api_s_t s; };'
        )

    def test_bad_options(self):
        for test_string in (
            'typedef t { option json = "{a}"; option other = "x"; u32 a; };',
            'typedef u8 t[4] [text="ip6"];',
            'typedef u8 t[6] [text="nothing"];',
            'typedef u8 t[5] [json="hex16-dot"];',
            'typedef u8 t[5] [json="hex8-colon|hex16-dot"];',
            'typedef u8 t[5] [text="hex8-colon|hex16-dot"];',
            'typedef u8 t[6] [json="hex8-colon|hex8-colon"];',
            'typedef u8 t[6] [json="hex8-colon|"];',
            'typedef u16 t[4] [json="dec8-dot"];',
            'typedef u8 t[4] [json="dec8-dot", other="x"];',
            'typedef u32 t [json="dec8-dot"];',
        ):
            self.rejects(test_string)


class TestDefine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parser = VPPAPI()

    def test_unknowntype(self):
        test_string = "define foo { foobar foo;};"
        with self.assertRaises(ParseError) as ctx:
            self.parser.parse_string(test_string)
        self.assertIn("Undefined type: foobar", str(ctx.exception))

        test_string = "define { u8 foo;};"
        with self.assertRaises(ParseError) as ctx:
            self.parser.parse_string(test_string)

    def test_flags(self):
        test_string = """
          manual_print dont_trace manual_endian define foo { u8 foo; };
          define foo_reply {u32 context; i32 retval; };
        """
        r = self.parser.parse_string(test_string)
        self.assertIsNotNone(r)
        s = self.parser.process(r)
        self.assertIsNotNone(s)
        for d in s["Define"]:
            if d.name == "foo":
                self.assertTrue(d.dont_trace)
                self.assertTrue(d.manual_endian)
                self.assertTrue(d.manual_print)
                self.assertFalse(d.autoreply)

        test_string = """
          nonexisting_flag define foo { u8 foo; };
        """
        with self.assertRaises(ParseError):
            self.parser.parse_string(test_string)

    def test_options(self):
        test_string = """
          define foo { option deprecated; u8 foo; };
          define foo_reply {u32 context; i32 retval; };
        """
        r = self.parser.parse_string(test_string)
        self.assertIsNotNone(r)
        s = self.parser.process(r)
        self.assertIsNotNone(s)

    def test_vla(self):
        test_string = """
          define foo { u8 foo[]; };
          define foo_reply {u32 context; i32 retval; };
        """
        with self.assertRaises(ValueError):
            self.parser.parse_string(test_string)


class TestService(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parser = VPPAPI()

    def test_service(self):
        test_string = """
         autoreply define show_version { u8 foo;};
         service { rpc show_version returns show_version_reply; };
        """
        r = self.parser.parse_string(test_string)
        s = self.parser.process(r)
        self.assertEqual(s["Service"][0].caller, "show_version")
        self.assertEqual(s["Service"][0].reply, "show_version_reply")


def get_crc(apistring, name):
    vppapigen.global_types = {}
    parser = vppapigen.VPPAPI()
    r = parser.parse_string(apistring)
    s = parser.process(r)
    foldup_crcs(s["Define"])
    d = [f for f in s["Define"] if f.name == name]
    return d[0].crc


class TestCRC(unittest.TestCase):
    def test_crc(self):
        test_string = """
         typedef list { u8 foo; };
         autoreply define foo { u8 foo; vl_api_list_t l;};
        """
        crc = get_crc(test_string, "foo")

        # modify underlying type
        test_string = """
         typedef list { u8 foo2; };
         autoreply define foo { u8 foo;  vl_api_list_t l;};
        """
        crc2 = get_crc(test_string, "foo")
        self.assertNotEqual(crc, crc2)

        # two user-defined types
        test_string = """
         typedef address { u8 foo2; };
         typedef list { u8 foo2; vl_api_address_t add; };
         autoreply define foo { u8 foo;  vl_api_list_t l;};
        """
        crc3 = get_crc(test_string, "foo")

        test_string = """
         typedef address { u8 foo3; };
         typedef list { u8 foo2; vl_api_address_t add; };
         autoreply define foo { u8 foo;  vl_api_list_t l;};
        """
        crc4 = get_crc(test_string, "foo")
        self.assertNotEqual(crc3, crc4)

        test_string = """
         typedef address { u8 foo3; };
         typedef list { u8 foo2; vl_api_address_t add; u8 foo3; };
         autoreply define foo { u8 foo;  vl_api_list_t l;};
        """
        crc5 = get_crc(test_string, "foo")
        self.assertNotEqual(crc4, crc5)

        test_string = """
typedef ip6_address
{
  u8 foo;
};
typedef srv6_sid_list
{
  u8 num_sids;
  u32 weight;
  u32 sl_index;
  vl_api_ip6_address_t sids[16];
};
autoreply define sr_policy_add
{
  u32 client_index;
  u32 context;
  vl_api_ip6_address_t bsid_addr;
  u32 weight;
  bool is_encap;
  bool is_spray;
  u32 fib_table;
  vl_api_srv6_sid_list_t sids;
};
"""

        crc = get_crc(test_string, "sr_policy_add")

        test_string = """
typedef ip6_address
{
  u8 foo;
};
typedef srv6_sid_list
{
  u8 num_sids;
  u32 weight;
  vl_api_ip6_address_t sids[16];
};
autoreply define sr_policy_add
{
  u32 client_index;
  u32 context;
  vl_api_ip6_address_t bsid_addr;
  u32 weight;
  bool is_encap;
  bool is_spray;
  u32 fib_table;
  vl_api_srv6_sid_list_t sids;
};
"""
        crc2 = get_crc(test_string, "sr_policy_add")

        self.assertNotEqual(crc, crc2)


class TestEnum(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parser = VPPAPI()

    def test_enum_as_enum(self):
        test_string = """\
enum tunnel_mode : u8
{
  /** point-to-point */
  TUNNEL_API_MODE_P2P = 0,
  /** multi-point */
  TUNNEL_API_MODE_MP,
};
"""
        r = self.parser.parse_string(test_string)
        self.assertIsNotNone(r)
        s = self.parser.process(r)
        for o in s["types"]:
            if o.type == "Enum":
                self.assertEqual(o.name, "tunnel_mode")
                break
        else:
            self.fail()

    def test_enumflag_as_enum(self):
        test_string = """\
enum virtio_flags {
        VIRTIO_API_FLAG_GSO = 1, /* enable gso on the interface */
        VIRTIO_API_FLAG_CSUM_OFFLOAD = 2, /* enable checksum offload without gso on the interface */
        VIRTIO_API_FLAG_GRO_COALESCE = 4, /* enable packet coalescing on tx side, provided gso enabled */
        VIRTIO_API_FLAG_PACKED = 8, /* enable packed ring support, provided it is available from backend */
        VIRTIO_API_FLAG_IN_ORDER = 16, /* enable in order support, provided it is available from backend */
        VIRTIO_API_FLAG_BUFFERING = 32 [backwards_compatible], /* enable buffering to handle backend jitter/delays */
};"""
        r = self.parser.parse_string(test_string)
        self.assertIsNotNone(r)
        s = self.parser.process(r)
        for o in s["types"]:
            if o.type == "Enum":
                self.assertEqual(o.name, "virtio_flags")
                break
        else:
            self.fail()


class TestEnumFlag(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parser = VPPAPI()

    def test_enum_as_enumflag(self):
        test_string = """\
enumflag tunnel_mode_ef : u8
{
  /** point-to-point */
  TUNNEL_API_MODE_P2P = 0,
  /** multi-point */
  TUNNEL_API_MODE_MP,
  TUNNEL_API_MODE_FOO,
  TUNNEL_API_MODE_BAR,
};"""
        with self.assertRaises(TypeError) as ctx:
            r = self.parser.parse_string(test_string)

        self.assertTrue(
            str(ctx.exception).startswith("tunnel_mode_ef is not a flag enum.")
        )

    def test_enumflag_as_enumflag(self):
        test_string = """\
enumflag virtio_flags_ef {
        VIRTIO_API_FLAG_GSO = 1, /* enable gso on the interface */
        VIRTIO_API_FLAG_CSUM_OFFLOAD = 2, /* enable checksum offload without gso on the interface */
        VIRTIO_API_FLAG_GRO_COALESCE = 4, /* enable packet coalescing on tx side, provided gso enabled */
        VIRTIO_API_FLAG_PACKED = 8, /* enable packed ring support, provided it is available from backend */
        VIRTIO_API_FLAG_IN_ORDER = 16, /* enable in order support, provided it is available from backend */
        VIRTIO_API_FLAG_BUFFERING = 32 [backwards_compatible], /* enable buffering to handle backend jitter/delays */
};"""
        r = self.parser.parse_string(test_string)
        self.assertIsNotNone(r)
        s = self.parser.process(r)
        for o in s["types"]:
            if o.type == "EnumFlag":
                self.assertEqual(o.name, "virtio_flags_ef")
                break
        else:
            self.fail()


if __name__ == "__main__":
    unittest.main(verbosity=2)
