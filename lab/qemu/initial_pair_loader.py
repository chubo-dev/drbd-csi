"""Issue 12 host renderer of the trusted guest forced-command wrapper (inert).

render(boot, expected) returns exact ASCII Python source for
/root/initial-entry. It embeds only repr() of the reviewed boot bytes and the
exact five-digest tuple; no path or command is interpolated. On every
invocation the wrapper checks SHA256 of the embedded bytes against
expected[3] BEFORE compiling them in a fresh namespace. It never imports by
path, reopens boot.py or uses bytecode. The boot module still checks the
media copy on install.

The wrapper bytes must be delivered independently by the trusted launcher as
an immutable part of future cloud-init. They are never accepted from media or
SSH. stage() delegates to initial_pair_media.stage. Its build gets
((media, expected, wrapper), ...) in side order. Nothing here executes guest
effects or enables a profile. Wrapper and boot bytes are never logged.
"""

import hashlib
import hmac
import re

import initial_pair_media as M
import initial_qmp

_Stop = initial_qmp._Stop
_HEX = re.compile(r"[0-9a-f]{64}\Z")
BOOT_MAX = 1 << 20

_TEMPLATE = r'''"""Trusted issue 12 forced-command wrapper (generated; immutable)."""

import hashlib
import hmac
import os
import sys

_EXPECTED = @EXPECTED@
_BOOT = @BOOT@
_ENTRY = "/root/initial-entry"
_PYTHON = "/usr/bin/python3"
_ROOT = "/root"
_MEDIA = "/mnt/initial"
_OBS_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


class _Fail(Exception):
    pass


def _load():
    if not (type(_BOOT) is bytes and 0 < len(_BOOT) <= 1 << 20
            and type(_EXPECTED) is tuple and len(_EXPECTED) == 5
            and hmac.compare_digest(hashlib.sha256(_BOOT).hexdigest(), _EXPECTED[3])):
        raise _Fail()
    ns = {"__name__": "initial_pair_boot"}
    exec(compile(_BOOT, "<initial-boot>", "exec", dont_inherit=True), ns)
    return ns


def _callbacks(ns, root):
    script = os.path.join(root, ns["SCRIPT"])
    observer = os.path.join(root, ns["OBSERVER_NAME"])

    def execute(argv, env):
        want = tuple(ns["PYTHON"][:3]) + (script,)
        if not (type(argv) is tuple and argv == want and type(env) is dict
                and sorted(env) == ["LC_ALL", "PATH", "SSH_ORIGINAL_COMMAND"]
                and env["PATH"] == _OBS_ENV["PATH"] and env["LC_ALL"] == "C"
                and env["SSH_ORIGINAL_COMMAND"] in ns["EXEC"]):
            raise _Fail()
        os.execve(argv[0], list(argv), dict(env))
        raise _Fail()

    def observe(argv):
        if not (type(argv) is tuple and len(argv) == 2 and argv[0] == observer
                and argv[1] in ("reboot", "postboot")):
            raise _Fail()
        os.execve(argv[0], list(argv), dict(_OBS_ENV))
        raise _Fail()
    return execute, observe


def _run(root, media, argv, env):
    """Verified dispatch. Tests reach it with temporary roots and inert execve."""
    if not (type(argv) is list and len(argv) == 2 and argv[0] == _ENTRY):
        raise _Fail()
    if argv[1] == "install":
        if "SSH_ORIGINAL_COMMAND" in env:
            raise _Fail()
        ns = _load()
        ns["_install_media"](root, media, _EXPECTED)
        return 0
    if argv[1] == "route":
        original = env.get("SSH_ORIGINAL_COMMAND")
        if type(original) is not str:
            raise _Fail()
        ns = _load()
        execute, observe = _callbacks(ns, root)
        ns["_route"](root, _EXPECTED, original, execute, observe)
    raise _Fail()


def main():
    try:
        if not (sys.flags.isolated and sys.flags.dont_write_bytecode
                and sys.executable == _PYTHON and os.geteuid() == 0):
            return 1
        return _run(_ROOT, _MEDIA, list(sys.argv), dict(os.environ))
    except BaseException:
        return 1


if __name__ == "__main__":
    os._exit(main())
'''


def render(boot, expected):
    """Exact ASCII wrapper bytes for independent trusted delivery."""
    if not (type(expected) is tuple and len(expected) == 5
            and all(type(x) is str and _HEX.match(x) for x in expected)):
        raise _Stop("loader-pins")
    if not (type(boot) is bytes and 0 < len(boot) <= BOOT_MAX):
        raise _Stop("loader-bytes")
    if not hmac.compare_digest(hashlib.sha256(boot).hexdigest(), expected[3]):
        raise _Stop("loader-digest")
    head, tail = _TEMPLATE.split("@BOOT@")
    src = head.replace("@EXPECTED@", repr(expected)) + repr(boot) + tail
    return src.encode("ascii")


def stage(parent, run, pairs, script, binary, boot, observer, pins, guard, build):
    """Stage both media sides, render both wrappers, call build once."""
    if not (callable(guard) and callable(build)):
        raise _Stop("loader-config")

    def inner(media):
        guard()
        if not (type(media) is tuple and len(media) == 2):
            raise _Stop("loader-plan")
        out = []
        for d, expected in media:
            guard()
            if expected[1:] != pins:
                raise _Stop("loader-plan")
            wrapper = render(boot, expected)
            guard()
            out.append((d, expected, wrapper))
        guard()
        result = build(tuple(out))
        guard()
        return result

    return M.stage(parent, run, pairs, script, binary, boot, observer, pins, guard, inner)
