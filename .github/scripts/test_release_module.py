"""Tests for release_module.py. Run: python3 .github/scripts/test_release_module.py"""

import contextlib
import hashlib
import io
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import release_module as rm  # noqa: E402


def mod(path="core", require=(), replace=()):
    return {
        "Module": {"Path": f"{rm.ROOT}/{path}"},
        "Require": [{"Path": p, "Version": v} for p, v in require] or None,
        "Replace": [{"Old": {"Path": p}, "New": {"Path": n}} for p, n in replace] or None,
    }


class TagTest(unittest.TestCase):
    def test_modules(self):
        for text, directory, version, pre in [
            ("core/v1.2.3", "core", "v1.2.3", False),
            ("core/v0.9.0-draft.1.1", "core", "v0.9.0-draft.1.1", True),
            ("adapters/registry/ethereum/v0.1.0", "adapters/registry/ethereum", "v0.1.0", False),
        ]:
            with self.subTest(text):
                tag = rm.parse_tag(text)
                self.assertEqual((tag.directory, tag.version, tag.prerelease), (directory, version, pre))
        self.assertEqual(rm.parse_tag("adapters/keystore/file/v1.0.0").base, "sage-adapters-keystore-file-v1.0.0")

    def test_refused(self):
        for text in [
            "v1.2.3",  # the root module has release.yml
            "core/1.2.3",
            "core/v1.2",
            "core/v01.2.3",
            "core/v1.2.3-01",
            "core/v1.2.3-",
            "core/v1.2.3+build",
            "core/v2.0.0",
            "core/v10.0.0-rc.1",
            "core/v1.2.3\n",
            "core/v1.2.3 x",
            "core/../v1.2.3",
            "core//v1.2.3",
            "/core/v1.2.3",
            "tools/codegraph/v1.0.0",
            "corelike/v1.0.0",
            "core/$(id)/v1.0.0",
            "core/v0.0.0-20261225040630-322e956858c7",
            "core/v1.2.4-0.20261225040630-322e956858c7",
            "adapters/registry/ethereum/chaintest/v1.0.0",
        ]:
            with self.subTest(text), self.assertRaises(rm.Refused):
                rm.parse_tag(text)


class ModTest(unittest.TestCase):
    tag = rm.parse_tag("adapters/websocket/v1.0.0")

    def problems(self, **kw):
        return rm.check_mod(self.tag, mod("adapters/websocket", **kw))

    def test_released_core(self):
        core = f"{rm.ROOT}/core"
        self.assertEqual(self.problems(require=[(core, "v0.9.0-draft.1.1"), ("golang.org/x/sys", "v0.50.0")]), [])
        self.assertEqual(self.problems(require=[(core, "v1.0.0")], replace=[(core, "../../core")]), [])
        self.assertEqual(self.problems(), [])

    def test_unreleased_core(self):
        for version in ["v0.0.0", "v0.0.0-20261225035949-d88c13b1e3c2", "v0.0.0-00010101000000-000000000000",
                        "v1.5.3-0.20260912042550-5ab9c7e46ef3", "v1.0.0-draft.1.0.20260912042550-5ab9c7e46ef3"]:
            with self.subTest(version):
                self.assertEqual(len(self.problems(require=[(f"{rm.ROOT}/core", version)])), 1)
        self.assertEqual(len(self.problems(require=[(rm.ROOT, "v1.5.3-0.20260912042550-5ab9c7e46ef3")])), 1)

    def test_pseudo_version_of_others(self):
        self.assertEqual(self.problems(require=[("example.com/x", "v0.0.0-20251001021608-1fe7b43fc4d6")]), [])
        self.assertEqual(self.problems(require=[(rm.ROOT + "-other", "v0.0.0")]), [])

    def test_other_module(self):
        self.assertEqual(len(rm.check_mod(self.tag, mod("core"))), 1)

    def test_replaced_dependency(self):
        self.assertEqual(len(self.problems(replace=[("golang.org/x/crypto", "../x")])), 1)


class CommandTest(unittest.TestCase):
    def test_refusal_is_a_failure(self):
        for args in (["check", "core/v2.0.0"], ["package", "x/v1.0.0", "unused"], ["published", "v1.0.0"]):
            with self.subTest(args), contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(rm.main(args), 1)
                self.assertTrue(err.getvalue().startswith("release refused: "))

    def test_notes_hold_the_lines_of_go_sum(self):
        lines = "path v1.0.0 h1:a\npath v1.0.0/go.mod h1:b\n"
        self.assertIn(f"```\n{lines}```\n", rm.notes(rm.parse_tag("core/v1.0.0"), lines, "c"))


class SumsTest(unittest.TestCase):
    def test_files(self):
        with tempfile.TemporaryDirectory() as name:
            d = pathlib.Path(name)
            for file in ("b.zip", "a.json", "NOTES.md", "SHA256SUMS"):
                (d / file).write_text(file)
            self.assertEqual(rm.main(["sums", name]), 0)
            want = "".join(f"{hashlib.sha256(f.encode()).hexdigest()}  {f}\n" for f in ("a.json", "b.zip"))
            self.assertEqual((d / "SHA256SUMS").read_text(), want)


if __name__ == "__main__":
    unittest.main()
