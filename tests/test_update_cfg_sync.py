"""A config change that can't reach the progress folder must not hold the project's lock through a whole-folder scan.

Every config write went through a forced sync: a range check's evidence save — one per verdict per neighbour — held
the project lock while it stat-ed every file of src/ and re-rendered the manifest, and the heavy tool calls queued
behind it holding compiler slots until nothing answered (a PS2 crew's hour-long wedge, py-spy showing ten threads in
Progress.sync). `_update_cfg` now syncs forced only when the change reaches the folder (progress.render_key: what the
manifest's render reads), and cheaply otherwise.
"""

import json
import threading

import pytest

from decompnet.app import saves
from decompnet.app.engine import RomNetwork


@pytest.fixture
def project(tmp_path, monkeypatch):
    net = RomNetwork(tmp_path / "app.db", tmp_path)
    cfg = {"kind": "rom", "platform": "n64", "rom": {"sha1": "demo"}, "instructions": "old"}
    with net.store.tx() as db:
        pid = db.execute("INSERT INTO projects(slug,name,root,config) VALUES('game','Game',?,?)",
                         (str(tmp_path / "game"), json.dumps(cfg))).lastrowid
        db.execute("INSERT INTO context_versions(project_id,version,header,created_at,unit) VALUES(?,1,'',0,'')", (pid,))
    monkeypatch.setattr(net, "apply_remote_layout", lambda *args: None)
    net.progress.sync("game", force=True)
    return net


def test_a_change_the_folder_doesnt_render_syncs_cheaply(project, monkeypatch):
    net = project
    deep_scans, syncs = [], []

    def signature(folder, *, deep=True):
        if deep:
            deep_scans.append(1)
        return ()

    real_sync = net.progress.sync

    def sync_spy(slug, *, force=False, **kwargs):
        if not kwargs.get("background"):  # _project syncs in the background on every read; this counts _update_cfg's
            syncs.append(force)
        return real_sync(slug, force=force, **kwargs)

    monkeypatch.setattr(type(net.progress), "_signature", staticmethod(signature))
    monkeypatch.setattr(net.progress, "sync", sync_spy)
    net._update_cfg("game", lambda cfg: cfg.setdefault("range_checks", []).append({"id": 1, "evidence": {}}))
    assert syncs == [False]  # a cheap check, not a forced sync
    assert not deep_scans  # and no whole-folder scan behind the project's lock


def test_a_change_the_folder_renders_syncs_forced(project, monkeypatch):
    net = project
    seen = []
    real_sync = net.progress.sync

    def sync_spy(slug, *, force=False, **kwargs):
        if not kwargs.get("background"):
            seen.append(force)
        return real_sync(slug, force=force, **kwargs)

    monkeypatch.setattr(net.progress, "sync", sync_spy)
    net._update_cfg("game", lambda cfg: cfg.__setitem__("priority", ["f"]))
    assert seen == [True]  # the manifest renders the priority: publish now, as before


def test_concurrent_saves_and_a_forced_sync_all_land(project):
    """Range-check-shaped saves must not make a compile's forced sync wait behind their own (the convoy's shape):
    all the writes land, and the folder ends exactly what the database renders."""
    net = project
    folder = saves.default_folder(net, "game")
    before = (folder / saves.MANIFEST).read_text()

    def save(k):
        net._update_cfg("game", lambda cfg, k=k: cfg.setdefault("range_checks", []).append({"id": k, "evidence": {}}))

    threads = [threading.Thread(target=save, args=(k,)) for k in range(8)]
    for t in threads:
        t.start()
    assert net.progress.sync("game", force=True) is False  # nothing to publish: the saves changed no rendered file
    for t in threads:
        t.join()
    assert before == (folder / saves.MANIFEST).read_text()  # the folder never saw a rewrite it didn't need
    assert len(net.cfg(net._project("game"))["range_checks"]) == 8
    assert "range_checks" not in json.loads(before)  # the manifest doesn't carry the checks at all


def test_function_row_writes_stay_cheap_with_a_large_config(project):
    """The dirty triggers used to ask whether the project is a ROM with json_extract on the whole config — parsed on
    every function-row write. A crew's 4,741 range checks made that config 7 MB, and the one progress apply a match
    triggers (20,000 function rows, two fires each) spent ~25 minutes parsing it: the verify-path hang. The triggers
    read projects.kind (a column, kept out of the config by its own trigger) and the writes are linear now."""
    import time

    net = project
    # the crew's real config here: 4,741 range checks, 7.2 MB. Sized past the bound so the test fails on the old
    # per-row json_extract, not just barely.
    checks, i = [], 0
    cfg = json.loads(net.store.one("SELECT config FROM projects WHERE slug='game'")["config"])
    packed = json.dumps(cfg)
    while len(packed) < 25_000_000:
        checks.extend({"id": i + k, "evidence": {}, "tasks": [], "spans": [[0x1000 + i + k, 0x1000 + i + k + 8]],
                       "said": "waiting: the neighbour is next in line for an agent" * 2}
                      for k in range(1000))
        i += 1000
        cfg["range_checks"] = checks
        packed = json.dumps(cfg)
    with net.store.tx() as db:
        db.execute("UPDATE projects SET config=? WHERE slug='game'", (packed,))
        assert len(packed) > 25_000_000
        db.execute("INSERT INTO functions(project_id,name,size,n_insns,status,unit) SELECT id,'f0',40,10,'open','a' "
                   "FROM projects WHERE slug='game'")
        for i in range(1, 250):
            db.execute("INSERT INTO functions(project_id,name,size,n_insns,status,unit) VALUES(?,?,?,?,?,?)",
                       (pid_of(db), f"f{i}", 40, 10, "open", "a"))
    started = time.monotonic()
    with net.store.tx() as db:
        for i in range(250):  # what one progress apply does: a status write per function row
            db.execute("UPDATE functions SET status='matched' WHERE name=?", (f"f{i}",))
    took = time.monotonic() - started
    assert took < 12, f"250 function-row writes took {took:.1f}s with a {len(packed) // 1_000_000} MB config: " \
                      "a trigger is still parsing the config per row"
    dirty = db.execute("SELECT functions FROM progress_dirty WHERE project_id=?", (pid_of(db),)).fetchone()
    assert dirty and dirty["functions"], "the writes must still mark the project dirty"


def pid_of(db):
    return db.execute("SELECT id FROM projects WHERE slug='game'").fetchone()["id"]


def test_projects_kind_is_maintained_out_of_the_config(project):
    net = project
    kind = net.store.one("SELECT kind FROM projects WHERE slug='game'")["kind"]
    assert kind == "rom", kind
    with net.store.tx() as db:
        cfg = json.loads(db.execute("SELECT config FROM projects WHERE slug='game'").fetchone()["config"])
        cfg["kind"] = "fork"
        db.execute("UPDATE projects SET config=? WHERE slug='game'", (json.dumps(cfg),))
    assert net.store.one("SELECT kind FROM projects WHERE slug='game'")["kind"] == "fork"
