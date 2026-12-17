"""The judge and try_compiler must build the same thing for the same toolchain and flags.

try_compiler, search_flags and the range checks judge through `_judge_with`, which built its compiler from a bare
toolchain+flags pair: a project compiler entry's include dirs, read-only paths, command and timeout were dropped, so
a free probe measured a build the judge itself could never produce. The compiler entry now travels whole
(project.compiler_settings), and the judge's score line names an applied range's compiler and flags, so a 30-50-point
judge-vs-try gap is diagnosable from the reply instead of costing probes (a PS2 crew measured the judge far below
try_compiler on identical C and spent rounds on the difference).
"""

import json

from decompnet.project import compiler_config, compiler_for, compiler_settings

from .test_claims import _game


def _project_config():
    """A compiler entry that says more than toolchain and flags, plus a range over one address."""
    return {"compiler": {"toolchain": "ee-gcc-3.2", "flags": ["-O2", "-G0"], "cmd": ["cc", "{src}", "-o", "{obj}"],
                         "ro_paths": ["vendor"], "include_dirs": ["include"], "timeout": 42, "sandbox": "none"},
            "compiler_ranges": [{"start": 0x1000, "end": 0x2000, "toolchain": "mwcps2-3.0.1",
                                 "flags": ["-O3", "-sdatathreshold", "0"]}]}


def test_a_ranges_compiler_is_the_projects_with_toolchain_and_flags_replaced():
    cfg = _project_config()
    assert compiler_for(cfg, 0x1800) == compiler_settings(cfg, "mwcps2-3.0.1", ["-O3", "-sdatathreshold", "0"])
    assert compiler_for(cfg, 0x1800)["include_dirs"] == ["include"]
    assert compiler_for(cfg, 0x1800)["timeout"] == 42
    assert compiler_for(cfg, 0x9000) is cfg["compiler"]  # outside the ranges: the project's own entry


def test_compiler_settings_replaces_only_what_it_names():
    cfg = _project_config()
    assert compiler_settings(cfg) == cfg["compiler"]
    assert compiler_settings(cfg, flags=["-O1"])["toolchain"] == "ee-gcc-3.2"
    assert compiler_settings(cfg, "ee-gcc-2.96")["flags"] == ["-O2", "-G0"]


def test_judging_builds_what_the_judge_builds(tmp_path, monkeypatch):
    """`_judge_with` passes the project's whole compiler entry on, not a bare toolchain+flags pair."""
    import decompnet.compiler as compiler_module
    import decompnet.project as project_module

    seen = {}

    def compiler_config_spy(root, cfg):
        seen["compiler"] = cfg["compiler"]
        return compiler_config(root, {"compiler": {**cfg["compiler"], "timeout": 0.01}})

    def compile_source_stub(cfg, header, source, trusted=False):
        seen["config"] = cfg
        return compiler_module.CompileResult(False, None, "stub")

    net, pid = _game(tmp_path, [("f", 10, "open")])
    with net.store.tx() as db:
        db.execute("UPDATE projects SET config=? WHERE id=?",
                   (json.dumps({**_project_config(), "kind": "rom"}), pid))
        fn = db.execute("SELECT * FROM functions WHERE name='f'").fetchone()
    proj = net.store.one("SELECT * FROM projects WHERE id=?", pid)
    monkeypatch.setattr(net, "_context", lambda *args, **kwargs: {"header": "x", "version": 1})
    monkeypatch.setattr(project_module, "compiler_config", compiler_config_spy)
    monkeypatch.setattr(compiler_module, "compile_source", compile_source_stub)
    net._judge_with(proj, fn, "ee-gcc-2.96", ["-O2"], "int f(){return 1;}")
    assert seen["compiler"]["toolchain"] == "ee-gcc-2.96"
    assert seen["compiler"]["flags"] == ["-O2"]
    assert seen["compiler"]["include_dirs"] == ["include"]  # not dropped: the judge builds with these too
    assert seen["compiler"]["timeout"] == 42  # the project's timeout, not a private one


def test_the_judge_names_a_ranges_compiler(tmp_path):
    net, pid = _game(tmp_path, [("f", 10, "open")])
    with net.store.tx() as db:
        db.execute("UPDATE functions SET vram=? WHERE name='f'", (0x1800,))
        db.execute("UPDATE projects SET config=? WHERE id=?", (json.dumps(_project_config()), pid))
    proj = net.store.one("SELECT * FROM projects WHERE id=?", pid)
    fn = net.store.one("SELECT * FROM functions WHERE name='f'")
    note = net._designated_note(proj, fn)
    assert "CodeWarrior" in note and "this address range's compiler" in note
    assert "-O3" in note and "sdatathreshold 0" in note
    with net.store.tx() as db:
        db.execute("UPDATE projects SET config=? WHERE id=?",
                   (json.dumps({"kind": "rom", **_project_config(), "compiler_ranges": []}), pid))
    proj = net.store.one("SELECT * FROM projects WHERE id=?", pid)
    assert net._designated_note(proj, fn) == ""  # the project's compiler needs no line


def test_compiler_config_carries_the_settings_through(tmp_path):
    """The merged entry the judge builds from reaches the sandbox compile command unchanged."""
    root = tmp_path / "proj"
    root.mkdir()
    own = compiler_settings(_project_config())
    del own["toolchain"]  # a "cmd" compiler: the command comes from the project, no toolchain to resolve
    built = compiler_config(root, {"compiler": own})
    assert built.cmd == ["cc", "{src}", "-o", "{obj}"]
    assert built.timeout == 42
    assert built.sandbox == "none"
    assert built.include_dirs == (str(root / "include"),)
    assert built.ro_paths == (str(root / "vendor"),)


def test_an_uncovered_address_in_a_mixed_game_says_what_the_judge_builds_with(tmp_path):
    """func_00160CB0, rounds of it: the judge built with the project's EE-GCC 3.2 while try_compiler probed
    CodeWarrior, and the 60-point gap read as a pipeline mystery — no applied range covered the address, and
    neither reply said which compiler it had used."""
    net, pid = _game(tmp_path, [("f", 10, "open")])
    fn = net.store.one("SELECT * FROM functions WHERE name='f'")
    with net.store.tx() as db:
        db.execute("UPDATE functions SET vram=? WHERE name='f'", (0x2000,))
        db.execute("UPDATE projects SET config=? WHERE id=?",
                   (json.dumps({**_project_config(), "compiler_ranges": [
                       {"start": 0x1000, "end": 0x1010, "toolchain": "mwcps2-3.0.1",
                        "flags": ["-O3", "-sdatathreshold", "0"]}]}), pid))
    proj = net.store.one("SELECT * FROM projects WHERE id=?", pid)
    fn = net.store.one("SELECT * FROM functions WHERE name='f'")
    note = net._designated_note(proj, fn)
    assert "EE-GCC 3.2" in note and "the project's compiler" in note and "no applied range covers" in note
    with net.store.tx() as db:
        db.execute("UPDATE functions SET vram=? WHERE name='f'", (0x1000,))
    fn = net.store.one("SELECT * FROM functions WHERE name='f'")
    assert "this address range's compiler" in net._designated_note(proj, fn)


def test_try_compiler_says_what_the_judge_would_build_with(tmp_path, monkeypatch):
    from decompnet.app.engine import RomNetwork
    from decompnet.scoring import DiffResult

    net = RomNetwork(tmp_path / "app.db", tmp_path)
    config = {"kind": "rom", "platform": "ps2",
              "compiler": {"toolchain": "ee-gcc-3.2", "flags": ["-O2", "-G0"]},
              "compiler_ranges": [{"start": 0x1000, "end": 0x1010, "toolchain": "mwcps2-3.0.1",
                                   "flags": ["-O3", "-sdatathreshold", "0"]}]}
    with net.store.tx() as db:
        pid = db.execute("INSERT INTO projects(slug,name,description,arch,big_endian,root,config) "
                         "VALUES('game','Game','','mips',0,?,?)",
                         (str(tmp_path), json.dumps(config))).lastrowid
        db.execute("INSERT INTO functions(project_id,name,vram,size,n_insns,status,unit) VALUES(?,?,?,?,?,'open','')",
                   (pid, "f", 0x2000, 40, 10))
    agent, _ = net.local_agent("a")
    monkeypatch.setattr(net, "_judge_with",
                        lambda *args, **kwargs: (False, DiffResult(50, 100, [], False), ""))
    said = net.try_compiler(agent, "game", "f", "mwcps2-3.0.1", "-O3 -sdatathreshold 0", source="int f(){return 1;}")
    assert "No applied range covers this address" in said and "EE-GCC 3.2 -O2 -G0" in said
    net._update_cfg("game", lambda cfg: cfg["compiler_ranges"].append(
        {"start": 0x2000, "end": 0x2010, "toolchain": "mwcps2-3.0.1", "flags": ["-O3", "-sdatathreshold", "0"]}))
    said = net.try_compiler(agent, "game", "f", "mwcps2-3.0.1", "-O3 -sdatathreshold 0", source="int f(){return 1;}")
    assert "No applied range covers" not in said
