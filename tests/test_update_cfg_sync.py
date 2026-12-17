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
