"""A match keeps the compiler that built it, and is validated with that one.

A game matched under one compiler whose project compiler later moved (the default changed, ranges came or went)
used to freeze: edit_context re-built every old match with today's compiler, and only the compiler that produced a
match reproduces its bytes, so every edit was rejected no matter how careful. The match now records its compiler in
its row (functions.meta) and the re-validation builds it with that record; matches from before the record fall back
to today's compiler, the way they always behaved.
"""

import json
import subprocess
import sys

import pytest

from decompnet import toolchains
from decompnet.app import saves
from decompnet.app.engine import RomNetwork
from decompnet.forks import csource

from .test_ps2 import DEMO, ELF, EXE, GAME, _name_the_game

pytestmark = pytest.mark.skipif(toolchains.installed("ee-gcc-2.96") is None or toolchains.installed("binutils-mips") is None,
                                reason="needs ee-gcc-2.96 and binutils-mips to build the PS2 demo")

# the demo game is built with ee-gcc-2.96 -O2 -G8 (the import's own guess), so its functions only match with those
# flags: add_score reads $gp-relative globals, whose addressing -G0 changes
MATCHED = ("clamp_s32", "add_score")
MOVED_FLAGS = ["-O2", "-G0"]
GAME_C = (GAME / "game.c").read_text()


@pytest.fixture
def matched(tmp_path):
    """The demo game imported, named and two functions matched under its own compiler (ee-gcc-2.96 -O2 -G8).
    Setting the compiler first events it, the way a project whose user (or import) picked one has in its history."""
    if not EXE.exists():
        subprocess.run([sys.executable, str(DEMO / "build.py")], check=True)
    net = RomNetwork(tmp_path / "app.db", tmp_path)
    slug = net.import_rom(EXE, confirmed=True, log=lambda *_: None)
    net.set_compiler(slug, "ee-gcc-2.96", ["-O2", "-G8"])
    agent = _name_the_game(net, slug, ELF)
    for name in MATCHED:
        res = net.attempt(agent, name, csource.get(GAME_C, name), slug)
        assert res["matched"], res["text"]
    return net, slug, agent


def record_of(net, slug, name):
    row = net.store.one("SELECT meta FROM functions WHERE project_id=? AND name=?",
                        net.project_row(slug)["id"], name)
    return (json.loads(row["meta"]) or {}).get("match_compiler")


def _moves_the_match(net, slug, name):
    """The default really did move under the match: its recorded C no longer reproduces its bytes with it."""
    proj = net._project(slug)
    fn = net._function(name, slug)
    ok, _, _ = net._judge_with(proj, fn, "ee-gcc-2.96", MOVED_FLAGS, fn["matched_source"])
    return not ok


def test_a_match_records_the_compiler_that_built_it(matched):
    net, slug, _ = matched
    for name in MATCHED:
        assert record_of(net, slug, name) == {"toolchain": "ee-gcc-2.96", "flags": ["-O2", "-G8"]}, name


def test_edits_survive_the_default_moving(matched):
    """The incident: matches made under one compiler, then the project's default flips — the header must still
    take edits, because each match is validated with the compiler its record names."""
    net, slug, agent = matched
    assert _moves_the_match(net, slug, "add_score"), "the demo's add_score should need -G8; the test's premise is gone"
    net.set_compiler(slug, "ee-gcc-2.96", MOVED_FLAGS)
    out = net.edit_context(agent, slug, "", "s32 demoq_extra(s32 v);\n", "a helper prototype")
    assert out.startswith("✅"), out
    assert net.rename_symbol(agent, slug, "g_score", "g_points").startswith("✅")


def test_a_match_without_a_record_still_guards_the_header(matched):
    """A match from before the record (every project's existing rows) validates with today's compiler, as before:
    it alone rejects the edit, and the ones with records don't turn up in the refusal."""
    net, slug, agent = matched
    with net.store.tx() as db:
        db.execute("UPDATE functions SET meta=NULL WHERE name='add_score'")
    net.set_compiler(slug, "ee-gcc-2.96", MOVED_FLAGS)
    out = net.edit_context(agent, slug, "", "s32 demoq_extra(s32 v);\n", "a helper prototype")
    assert out.startswith("❌ REJECTED"), out
    assert "add_score" in out and "clamp_s32" not in out


def test_the_re_record_restores_a_matchs_compiler(matched):
    """The repair for the projects this fix ships to: matches whose record is gone get it back from the project's
    history (the compiler events say what was in force when each matched; a compile verifies it), and the header
    takes edits again after the default moved."""
    net, slug, agent = matched
    with net.store.tx() as db:
        db.execute("UPDATE functions SET meta=NULL")
    net.set_compiler(slug, "ee-gcc-2.96", MOVED_FLAGS)
    out = net.record_match_compilers(slug)
    assert out["recorded"] == 2 and out["total"] == 2 and out["left"] == 0 and out["verified"] == 0, out
    for name in MATCHED:
        assert record_of(net, slug, name) == {"toolchain": "ee-gcc-2.96", "flags": ["-O2", "-G8"]}, name
    assert net.edit_context(agent, slug, "", "s32 demoq_extra(s32 v);\n", "a helper prototype").startswith("✅")


def test_a_repair_re_derives_a_stale_record(matched):
    """A record that no longer reproduces its match (the crew matched under one compiler, the record names
    another) rejects edits the edit can't have broken. The repair re-derives the record from the project's
    history and the header takes the edit again; a record that still reproduces stays as it is."""
    net, slug, agent = matched
    assert _moves_the_match(net, slug, "add_score"), "the demo's add_score should need -G8; the test's premise is gone"
    with net.store.tx() as db:
        row = db.execute("SELECT meta FROM functions WHERE name='add_score'").fetchone()
        meta = json.loads(row["meta"])
        meta["match_compiler"] = {"toolchain": "ee-gcc-2.96", "flags": MOVED_FLAGS}  # a record that doesn't hold
        db.execute("UPDATE functions SET meta=? WHERE name='add_score'", (json.dumps(meta),))
    out = net.edit_context(agent, slug, "", "s32 demoq_extra(s32 v);\n", "a helper prototype")
    assert out.startswith("❌ REJECTED"), out
    assert "add_score" in out
    fixed = net.record_match_compilers(slug, functions=["add_score"])
    assert fixed["recorded"] == 1 and fixed["verified"] == 0 and fixed["left"] == 0, fixed
    assert fixed["details"] == [{"name": "add_score", "action": "re-recorded",
                                 "compiler": {"toolchain": "ee-gcc-2.96", "flags": ["-O2", "-G8"]}}], fixed
    assert record_of(net, slug, "add_score") == {"toolchain": "ee-gcc-2.96", "flags": ["-O2", "-G8"]}
    assert record_of(net, slug, "clamp_s32") == {"toolchain": "ee-gcc-2.96", "flags": ["-O2", "-G8"]}  # untouched
    assert net.edit_context(agent, slug, "", "s32 demoq_extra(s32 v);\n", "a helper prototype").startswith("✅")


def test_a_repair_verifies_a_record_that_holds(matched):
    net, slug, agent = matched
    out = net.record_match_compilers(slug, functions=list(MATCHED))
    assert out["recorded"] == 0 and out["verified"] == 2 and out["total"] == 2 and out["left"] == 0, out
    assert [d["action"] for d in out["details"]] == ["verified", "verified"], out


def test_a_restore_rejudges_a_saved_match_with_its_record(matched, tmp_path):
    """A save taken after the default moved (the incident's shape: matches recorded under one compiler, the
    project's compiler another) comes back on another computer with its matches intact: each is judged with the
    compiler its record names, though the save's default can't reproduce it."""
    net, slug, _ = matched
    net.set_compiler(slug, "ee-gcc-3.2", MOVED_FLAGS)
    folder = tmp_path / "save"
    saves.save(net, slug, folder)
    manifest = json.loads((folder / saves.MANIFEST).read_text(encoding="utf-8"))
    assert manifest["functions"]["add_score"]["compiler"] == {"toolchain": "ee-gcc-2.96", "flags": ["-O2", "-G8"]}
    (tmp_path / "other").mkdir()
    other = RomNetwork(tmp_path / "other" / "app.db", tmp_path / "other")
    out = saves.restore(other, str(folder), EXE, log=lambda *_: None)
    assert not out.get("lost"), out
    row = other.store.one("SELECT status, meta FROM functions WHERE name='add_score'")
    assert row["status"] == "matched"
    assert json.loads(row["meta"])["match_compiler"] == {"toolchain": "ee-gcc-2.96", "flags": ["-O2", "-G8"]}
