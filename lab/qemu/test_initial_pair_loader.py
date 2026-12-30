"""Issue 12: host stage through both generated wrappers and the real boot module (inert)."""

import os
from contextlib import contextmanager
import types
import unittest
from unittest import mock

import initial_pair_boot as B
import initial_pair_loader as L
import initial_pair_media as M
import initial_qmp
import test_initial_pair_payload as TP

_Stop = initial_qmp._Stop
RUN, PAIRS = TP.RUN, TP.PAIRS
PINS4 = TP.PINS + TP.EXTRA
ENTRY = "/root/initial-entry"
ENV = {"PATH": B.ENV_PATH, "LC_ALL": "C"}
FLAGS = types.SimpleNamespace(isolated=1, dont_write_bytecode=1)


def load(wrapper, compile_spy=None):
    ns = {"__name__": "initial_entry_test"}
    exec(compile(wrapper, "<wrapper>", "exec"), ns)
    if compile_spy is not None:
        ns["compile"] = compile_spy
    return ns


class LoaderTest(TP.Base):
    def setUp(self):
        super().setUp()
        self.builds = []
        self.execs = []

    def fake_execve(self, path, argv, env):
        self.execs.append((path, tuple(argv), dict(env)))  # returns: must be rejected

    def stage(self, build, pins=PINS4, boot=TP.BOOT, guard=None):
        def wrapped(plan):
            self.builds.append(plan)
            return build(plan)
        return L.stage(self.parent, RUN, PAIRS, TP.SCRIPT, TP.BINARY, boot, TP.OBSERVER,
                       pins, guard or self.guard, wrapped)

    def stop(self, code, *a, **kw):
        with self.assertRaises(_Stop) as cm:
            self.stage(*a, **kw)
        self.assertEqual(cm.exception.args[0], code)

    def fresh(self, name):
        self.parent = os.path.join(self.tmp, name)
        os.mkdir(self.parent, 0o700)

    def run_ns(self, ns, root, media, argv, env):
        with mock.patch.object(os, "execve", self.fake_execve):
            return ns["_run"](root, media, argv, env)

    @contextmanager
    def boot_error(self, ns, name):
        # Each verified load defines fresh exception classes. Check the
        # exact class from this invocation, without caching the boot module.
        loaded = []
        load_boot = ns["_load"]

        def capture():
            module = load_boot()
            loaded.append(module)
            return module

        with mock.patch.dict(ns, {"_load": capture}), self.assertRaises(Exception) as cm:
            yield
        self.assertEqual(len(loaded), 1)
        self.assertIs(type(cm.exception), loaded[0][name])

    def test_both_sides_wrappers_install_and_all_selectors(self):
        def build(plan):
            self.assertEqual(len(plan), 2)
            for i, (d, expected, wrapper) in enumerate(plan):
                self.assertEqual(d, os.path.join(self.parent, "side%d" % i, "media"))
                self.assertEqual(expected[1:], PINS4)
                self.assertEqual(wrapper, L.render(TP.BOOT, expected))
                wrapper.decode("ascii")
                self.assertNotIn(d.encode(), wrapper)
                _, root = self.side(i)
                ns = load(wrapper)
                self.assertEqual(self.run_ns(ns, root, d, [ENTRY, "install"], {}), 0)
                self.assertIn(B.OBSERVER_NAME, os.listdir(root))
                argv = ("/usr/bin/python3", "-I", "-B", os.path.join(root, B.SCRIPT))
                obs = os.path.join(root, B.OBSERVER_NAME)
                want = [(argv[0], argv, dict(ENV, SSH_ORIGINAL_COMMAND=s)) for s in B.EXEC]
                want += [(obs, (obs, m), ENV) for m in ("reboot", "postboot")]
                del self.execs[:]
                for sel in B.EXEC + tuple(B.OBSERVE):
                    # execve returning is itself a failure: Uncertain, no retry
                    with self.boot_error(ns, "Uncertain"):
                        self.run_ns(ns, root, d, [ENTRY, "route"], {"SSH_ORIGINAL_COMMAND": sel})
                self.assertEqual(self.execs, want)
            return "built"
        self.assertEqual(self.stage(build), "built")
        self.assertEqual(len(self.builds), 1)

    def test_render_rejects_bad_pins_and_boot(self):
        good = ("a" * 64,) * 3 + (PINS4[2], "b" * 64)
        for e in (good[:4], list(good), good[:4] + ("B" * 64,), good[:4] + ("0" * 63,)):
            with self.assertRaises(_Stop) as cm:
                L.render(TP.BOOT, e)
            self.assertEqual(cm.exception.args[0], "loader-pins")
        for boot, code in ((b"", "loader-bytes"), (bytearray(TP.BOOT), "loader-bytes"),
                           (b"x" * (L.BOOT_MAX + 1), "loader-bytes"),
                           (TP.BOOT + b"#", "loader-digest")):
            with self.assertRaises(_Stop) as cm:
                L.render(boot, good)
            self.assertEqual(cm.exception.args[0], code)

    def test_stage_wrong_boot_and_guard_loss_never_build(self):
        self.stop("media-digest", lambda p: None, boot=TP.BOOT + b"#")
        for limit in (3, 30, 60):
            n = [0]

            def guard():
                n[0] += 1
                if n[0] >= limit:
                    raise _Stop("guard")
            self.fresh("g%d" % limit)
            self.stop("guard", lambda p: None, guard=guard)
        self.assertEqual(self.builds, [])
        state = {"built": False}

        def after():
            if state["built"]:
                raise _Stop("guard")

        def build(p):
            state["built"] = True
        self.fresh("after")
        self.stop("guard", build, guard=after)
        self.assertEqual(len(self.builds), 1)

    def test_host_media_tamper_before_verify_never_builds(self):
        real = M._verify

        def tamper(media, expected, guard):
            with open(os.path.join(media, "boot.py"), "ab") as f:
                f.write(b"#")
            return real(media, expected, guard)
        with mock.patch.object(M, "_verify", tamper):
            self.stop("media-verify", lambda p: None)
        self.assertEqual(self.builds, [])

    def test_altered_embedded_boot_refuses_before_compile(self):
        def build(plan):
            d, expected, wrapper = plan[0]
            old = b"Opaque refusal; carries no detail."
            self.assertIn(old, wrapper)
            bad = wrapper.replace(old, b"Opaque refusal; carries no detaiL.")
            compiled = []
            ns = load(bad, lambda *a, **k: compiled.append(a))
            _, root = self.side(0)
            for argv, env in (([ENTRY, "install"], {}),
                              ([ENTRY, "route"], {"SSH_ORIGINAL_COMMAND": B.EXEC[0]})):
                with self.assertRaises(ns["_Fail"]):
                    self.run_ns(ns, root, d, argv, env)
            self.assertEqual(compiled, [])
            self.assertEqual(os.listdir(root), [])
            return "done"
        self.stage(build)
        self.assertEqual(self.execs, [])

    def test_swapped_plan_altered_media_and_observer_drift(self):
        def build(plan):
            ns0, ns1 = load(plan[0][2]), load(plan[1][2])
            _, r = self.side(0)
            with self.boot_error(ns0, "Refused"):  # side 0 wrapper, side 1 media
                self.run_ns(ns0, r, plan[1][0], [ENTRY, "install"], {})
            self.assertEqual(os.listdir(r), [])
            d1 = plan[1][0]
            with open(os.path.join(d1, "boot.py"), "ab") as f:
                f.write(b"#")
            _, r1 = self.side(1)
            with self.boot_error(ns1, "Refused"):
                self.run_ns(ns1, r1, d1, [ENTRY, "install"], {})
            self.assertEqual(os.listdir(r1), [])
            _, r2 = self.side(2)
            self.run_ns(ns0, r2, plan[0][0], [ENTRY, "install"], {})
            with open(os.path.join(r2, B.OBSERVER_NAME), "ab") as f:
                f.write(b"#")
            for sel in B.EXEC + tuple(B.OBSERVE):
                with self.boot_error(ns0, "Refused"):
                    self.run_ns(ns0, r2, plan[0][0], [ENTRY, "route"], {"SSH_ORIGINAL_COMMAND": sel})
            return "done"
        self.stage(build)
        self.assertEqual(self.execs, [])

    def test_argv_selector_injection_and_partial_install(self):
        def build(plan):
            d, expected, wrapper = plan[0]
            ns = load(wrapper)
            _, root = self.side(0)
            for argv, env in (([ENTRY], {}), ([ENTRY, "install", "x"], {}),
                              (["/tmp/entry", "install"], {}), ((ENTRY, "install"), {}),
                              ([ENTRY, "shell"], {}),
                              ([ENTRY, "install"], {"SSH_ORIGINAL_COMMAND": B.EXEC[0]}),
                              ([ENTRY, "route"], {})):
                with self.assertRaises(ns["_Fail"]):
                    self.run_ns(ns, root, d, argv, env)
            self.assertEqual(os.listdir(root), [])
            with mock.patch.object(os, "fchmod", side_effect=OSError("x")):
                with self.boot_error(ns, "Refused"):
                    self.run_ns(ns, root, d, [ENTRY, "install"], {})
            self.assertEqual(os.listdir(root), [B.PLAN])
            for sel in ("exec /root/initial-scan;sh", "exec /root/initial-observer", "",
                        B.EXEC[1]):
                with self.boot_error(ns, "Refused"):
                    self.run_ns(ns, root, d, [ENTRY, "route"], {"SSH_ORIGINAL_COMMAND": sel})
            with self.boot_error(ns, "Refused"):  # no retry succeeds after partial
                self.run_ns(ns, root, d, [ENTRY, "install"], {})
            return "done"
        self.stage(build)
        self.assertEqual(self.execs, [])

    def test_real_main_opaque_and_dispatch(self):
        def build(plan):
            d, expected, wrapper = plan[1]
            ns = load(wrapper)
            self.assertEqual((ns["_ROOT"], ns["_MEDIA"], ns["_ENTRY"]),
                             ("/root", "/mnt/initial", ENTRY))
            _, root = self.side(1)
            ns["_ROOT"], ns["_MEDIA"] = root, d  # namespace-only test seam

            def main(argv, env, euid=0, flags=FLAGS, exe="/usr/bin/python3"):
                # Only the entry check sees simulated guest credentials.
                # The boot module checks real ownership of the temporary files.
                entry_sys = types.SimpleNamespace(argv=argv, flags=flags, executable=exe)
                entry_os = types.SimpleNamespace(geteuid=lambda: euid, environ=env,
                                                 path=os.path, execve=self.fake_execve)
                with mock.patch.dict(ns, {"sys": entry_sys, "os": entry_os}):
                    return ns["main"]()
            bad = types.SimpleNamespace(isolated=0, dont_write_bytecode=1)
            nob = types.SimpleNamespace(isolated=1, dont_write_bytecode=0)
            for kw in ({"euid": 1000}, {"flags": bad}, {"flags": nob}, {"exe": "/tmp/py"}):
                self.assertEqual(main([ENTRY, "install"], {}, **kw), 1)
            self.assertEqual(os.listdir(root), [])
            self.assertEqual(main([ENTRY, "install"], {}), 0)
            self.assertEqual(main([ENTRY, "install"], {}), 1)  # no reinstall
            self.assertEqual(main([ENTRY, "route"], {"SSH_ORIGINAL_COMMAND": B.EXEC[0]}), 1)
            self.assertEqual(len(self.execs), 1)
            self.assertEqual(self.execs[0][2]["SSH_ORIGINAL_COMMAND"], B.EXEC[0])
            self.assertEqual(main([ENTRY, "route", "x"], {"SSH_ORIGINAL_COMMAND": B.EXEC[0]}), 1)
            self.assertEqual(len(self.execs), 1)
            return "done"
        self.stage(build)


if __name__ == "__main__":
    unittest.main()
