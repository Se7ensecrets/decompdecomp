"""The compiler a ROM project builds each function with: its compile command, from the project's config."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

from . import kits, linuxvm, toolchains, wsl
from .compiler import CompilerConfig


def compiler_settings(cfg: dict, toolchain: str | None = None, flags: list[str] | None = None) -> dict:
    """The project's compiler entry with another toolchain and flags in it, everything else it says kept (a kit's
    read-only paths, the project's include dirs, its command and timeout). Every compile outside the judge's own
    attempt path (try_compiler, search_flags, the range checks' verdicts) must build exactly what the judge would
    build with the same toolchain and flags: a bare toolchain+flags pair drops those settings and measures a build
    the judge can never produce (a PS2 crew measured the judge 30-50 points below try_compiler on identical C and
    burned rounds on the difference)."""
    own = {**cfg["compiler"]}
    if toolchain is not None:
        own["toolchain"] = toolchain
    if flags is not None:
        own["flags"] = flags
    return own


def compiler_for(cfg: dict, vram: int | None) -> dict:
    """The compiler a function at `vram` is built with: its address range's, for a game built by more than one (GTA
    San Andreas: EE-GCC 2.95.3, and CodeWarrior 3.0.1 -O3 for some of its code), else the project's."""
    for r in cfg.get("compiler_ranges") or []:
        if vram is not None and r["start"] <= vram < r["end"]:
            return compiler_settings(cfg, r["toolchain"], r["flags"])
    return cfg["compiler"]


def match_compiler_digest(fn, source: str) -> str:
    """A digest of the match a compiler record speaks for: the matched C and the function's bytes as they stood when
    the record was written or last confirmed to reproduce. A record is only wrong after the fact — the match was
    edited, re-split or re-imported since — and this catches exactly that: a caller that trusts records to skip a
    compile skips only when the digest still matches, and otherwise measures the C itself."""
    try:
        target = fn["target"] or ""
    except (KeyError, IndexError):
        target = ""
    if isinstance(target, str):
        target = target.encode("utf-8", "replace")
    return hashlib.sha1(source.encode("utf-8", "replace") + b"\x00" + target).hexdigest()


def match_compiler_of(fn) -> dict | None:
    """The compiler a matched function's C was built with when it matched, from its row's meta: what regression_test
    re-validates the match with. A project's compiler can change under an old match (the default moves, ranges come
    and go), and then only the compiler that produced the match reproduces its bytes — validating the match with
    today's compiler would reject edits that are fine (a PS2 game whose default moved twice froze its header: every
    edit was rejected because hundreds of old matches no longer validated). None: the match predates the record (or a
    fork's build made it, which no single entry describes) — callers fall back to the compiler the function's address
    builds with today."""
    try:
        meta = json.loads(fn["meta"] or "{}")
    except ValueError:
        return None
    recorded = meta.get("match_compiler") if isinstance(meta, dict) else None
    return recorded if isinstance(recorded, dict) and recorded else None


def unknown_compiler_message(toolchain: str) -> str:
    """What a project whose config names a compiler decompdecomp doesn't have says wherever it surfaces (compiling,
    autopilot): what's wrong and the one thing to do about it. The registry's own "known: ..." list named 50 ids and
    no way out (#118: a project from another tool opened with that error)."""
    return (f"this project's compiler {toolchain!r} isn't one decompdecomp has: pick a compiler in this project's "
            "Settings, then try again")


def compiler_config(root: Path, cfg: dict) -> CompilerConfig:
    """Build the sandboxed compile command for a project.

    Either `cmd` (a full command with {src} {obj} {include} placeholders) or `toolchain` (a registry id,
    see toolchains.toml) plus optional `flags`. With a toolchain, `{tc}` expands to its install directory,
    which is mounted read-only into the sandbox together with any runtime it requires."""
    c = cfg["compiler"]
    if (own := kits.own_compiler(c.get("toolchain", ""))) is not None and not own.like:
        return _own_config(root, c, own)
    ro_paths = [str((root / p).resolve()) for p in c.get("ro_paths", [])]
    runtime32 = None
    linux = False
    vm = False
    prelude, cplusplus = "", False
    if "toolchain" in c:
        try:
            tc = toolchains.get(own.like if own else c["toolchain"])  # (a copy of the user's runs as its pack does)
        except toolchains.ToolchainError:
            raise toolchains.ToolchainError(unknown_compiler_message(c["toolchain"])) from None
        prelude, cplusplus = tc.prelude, tc.cplusplus
        vm = tc.via_vm
        linux = tc.via_wsl  # Windows: a Linux toolchain, run inside WSL 2
        if own and vm:
            raise toolchains.ToolchainError(
                f"{tc.name} needs the Linux runner, which cannot read your own compiler kit in place. "
                "Choose a locally supported compiler or use this kit on Linux.")
        if linux and not (ok := wsl.status())[0]:
            raise toolchains.ToolchainError(f"{tc.name} is a Linux program: on Windows it runs in WSL 2. {ok[1]}")
        dirs = ((own.root, *(toolchains.require(d, linux) for d in tc.requires)) if own
                else toolchains.runtime_dirs(tc.id))
        try:
            where_tools = (linuxvm.prepare_tools(dirs) if vm else
                           wsl.prepare_tools(dirs) if linux else tuple(str(directory) for directory in dirs))
        except (OSError, subprocess.SubprocessError, linuxvm.VMError) as error:
            raise toolchains.ToolchainError(f"{tc.name} couldn't prepare its compiler runtime: {error}") from None
        tc_dir = where_tools[0]
        ro_paths += [str(d) for d in dirs]
        if "runtime-i386" in tc.requires and not linux and not vm:  # in WSL its programs bring the runtime themselves
            runtime32 = str(toolchains.require("runtime-i386"))
        flags = c.get("flags", tc.flags)
        if c.get("cmd"):
            base = c["cmd"]
        elif tc.cmd:  # a full template ({flags} expands to the flags)
            base = [x for a in tc.cmd for x in (flags if a == "{flags}" else [a])]
        else:
            base = [*tc.cc, *flags, "-I{include}", "{src}", "-o", "{obj}"]
        # The bundled Mac app owns a supported Python; /usr/bin/python3 may still be 3.9 and cannot run maspsx.
        # Linux sandboxes and WSL use their own python3, not a host interpreter outside their mounts.
        python = sys.executable if sys.platform == "darwin" and not vm else "python3"
        cmd = [a.replace("{tc}", tc_dir).replace("{python}", python) for a in base]
        for dep, where in zip(tc.requires, where_tools[1:]):  # {tc:<id>} is another toolchain this one needs
            cmd = [a.replace(f"{{tc:{dep}}}", where) for a in cmd]
    else:
        cmd = list(c["cmd"])
    return CompilerConfig(
        cmd=cmd,
        timeout=float(c.get("timeout", 15)),
        sandbox=c.get("sandbox", "auto"),

        ro_paths=tuple(ro_paths),
        include_dirs=tuple(str((root / p).resolve()) for p in c.get("include_dirs", [])),
        runtime32=runtime32,
        wsl=linux,
        linux_vm=vm,
        prelude=prelude,
        cplusplus=cplusplus,
    )


def _own_config(root: Path, c: dict, own: kits.OwnCompiler) -> CompilerConfig:
    """A compiler in the user's own kit copy (kits.OwnCompiler), run where it is: its exe through the runner it needs
    (wibo for a Windows program off Windows), its copy mounted read-only in the sandbox, the copy's headers searched
    after the project's own. Nothing is copied. shortcut: GCC-style arguments (-c, -I, -o), which every ROM kit
    compiler so far takes; a Visual C++ kit in ROM mode would need its own argument style on OwnCompiler."""
    if own.runner == "wine":
        raise toolchains.ToolchainError(f"{own.name} needs wine, which ROM-mode compiling doesn't run yet: use a "
                                        "compiler of that SDK that runs natively or through wibo")
    runner = []
    if own.runner == "wibo" and sys.platform != "win32":
        runner = [str(toolchains.ensure("wibo", log=lambda *_: None) / "wibo")]
    cmd = [*runner, str(own.exe), *own.args, *c.get("flags", own.flags), *(f"-I{d}" for d in own.includes),
           "-I{include}", "{src}", "-o", "{obj}"]
    ro = [str((root / p).resolve()) for p in c.get("ro_paths", [])]
    ro += [str(own.root or own.exe.parent), *map(str, own.includes), *([str(Path(runner[0]).parent)] if runner else [])]
    return CompilerConfig(
        cmd=cmd, timeout=float(c.get("timeout", 15)), sandbox=c.get("sandbox", "auto"), ro_paths=tuple(dict.fromkeys(ro)),
        include_dirs=tuple(str((root / p).resolve()) for p in c.get("include_dirs", [])))
