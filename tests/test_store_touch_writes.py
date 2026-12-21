"""A touch-class write skips instead of queueing behind a long transaction.

The store has one writer lock, and a legitimate transaction can hold it for a while (a rename rewriting every
matched source, a judge applying a save). Small writes that a round stale makes no difference — an agent's
last_seen stamp, a usage counter, a progress revision, the sync's baseline record — used to queue behind it while
holding whatever else they carried (the per-project sync lock, a tool call): a crew's tool calls all stalled at
authenticate, and the drafts loop parked on the sync lock, for the length of one rename. Those writes now bound
their wait (Store.tx's timeout, StoreBusy) and skip; the next round writes them.
"""

import json
import threading
import time

import pytest

from decompnet.app import saves, tool_policy
from decompnet.app.engine import RomNetwork
from decompnet.store import Store, StoreBusy, TOUCH_LOCK_WAIT


@pytest.fixture
def net(tmp_path):
    return RomNetwork(tmp_path / "app.db", tmp_path)


def _hold_lock(store, release: threading.Event, taken: threading.Event):
    with store.lock:
        taken.set()
        release.wait(5)


def test_a_timed_tx_skips_when_the_writer_lock_is_busy():
    store = Store(":memory:")
    release, taken = threading.Event(), threading.Event()
    holder = threading.Thread(target=_hold_lock, args=(store, release, taken), daemon=True)
    holder.start()
    assert taken.wait(5)
    try:
        with pytest.raises(StoreBusy):
            with store.tx(timeout=0.01) as db:
                pass  # pragma: no cover
    finally:
        release.set()
        holder.join(5)
    with store.tx(timeout=5) as db:  # once the holder lets go, the write goes through
        db.execute("CREATE TABLE t(x)")
    assert store.one("SELECT COUNT(*) AS n FROM t")["n"] == 0


def test_an_untimed_tx_still_waits_for_the_lock():
    store = Store(":memory:")
    release, taken = threading.Event(), threading.Event()
    holder = threading.Thread(target=_hold_lock, args=(store, release, taken), daemon=True)
    holder.start()
    assert taken.wait(5)
    done = []

    def write():
        with store.tx() as db:
            db.execute("CREATE TABLE t(x)")
        done.append(True)

    writer = threading.Thread(target=write, daemon=True)
    writer.start()
    time.sleep(0.3)
    assert not done  # still waiting, not failed
    release.set()
    writer.join(5)
    assert done


def test_authenticate_survives_a_busy_writer(net):
    """A tool call's token check must answer even while a rename holds the writer lock: the last_seen touch skips."""
    token = net.register_agent("alex", "you")
    release, taken = threading.Event(), threading.Event()
    holder = threading.Thread(target=_hold_lock, args=(net.store, release, taken), daemon=True)
    holder.start()
    assert taken.wait(5)
    try:
        assert net.authenticate(token).name == "alex"
    finally:
        release.set()
        holder.join(5)


def test_a_usage_flush_keeps_its_counts_for_the_next_round(net):
    """flush drops its buffer only once the write lands: a busy lock must not lose the counting."""
    net._tool_calls = {"claim_function": (1, time.time())}
    release, taken = threading.Event(), threading.Event()
    holder = threading.Thread(target=_hold_lock, args=(net.store, release, taken), daemon=True)
    holder.start()
    assert taken.wait(5)
    try:
        tool_policy.flush(net)
        assert net._tool_calls  # still buffered
    finally:
        release.set()
        holder.join(5)
    tool_policy.flush(net)
    assert not net._tool_calls
    assert net.store.one("SELECT calls AS n FROM agent_tool_usage WHERE name='claim_function'")["n"] == 1


def test_a_revision_record_skips_a_busy_writer(tmp_path):
    """_remember_revision must not park a sync (holding the project lock) behind a long transaction; the next
    publish re-records, and the folder's manifest is the truth on disk meanwhile."""
    net = RomNetwork(tmp_path / "app.db", tmp_path)
    with net.store.tx() as db:
        db.execute("INSERT INTO projects(slug,name,root,config) VALUES('game','Game',?,'{}')", (str(tmp_path),))
    release, taken = threading.Event(), threading.Event()
    holder = threading.Thread(target=_hold_lock, args=(net.store, release, taken), daemon=True)
    holder.start()
    assert taken.wait(5)
    try:
        saves._remember_revision(net, "game", {"revision": 4})
    finally:
        release.set()
        holder.join(5)
    assert "progress_revision" not in net.store.one("SELECT config FROM projects WHERE slug='game'")["config"]
    saves._remember_revision(net, "game", {"revision": 4})
    assert saves._stored_revision(json.loads(
        net.store.one("SELECT config FROM projects WHERE slug='game'")["config"])) == 4


def test_the_touch_wait_is_short():
    """The whole point: a touch must give up in well under a second, not park a tool call on a long tx."""
    assert TOUCH_LOCK_WAIT <= 0.5