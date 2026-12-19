"""The app's check worker must never stall for good: a compile that can't be stopped holds its compiler slot, and
the worker's wait for a slot used to be unbounded and silent (the app's checks stalled until a restart, with the
worker holding its run lock and nothing in the log). The wait is bounded now, the WSL kill is bounded, and a run
that fails survives to log it.
"""

import io
import json
import subprocess
import sys
import time

import pytest

from .test_claims import _game


def _project_config():
    return {"kind": "rom", "compiler": {"toolchain": "ee-gcc-3.2", "flags": ["-O2", "-G0"],
                                        "cmd": ["cc", "{src}", "-o", "{obj}"], "timeout": 1, "sandbox": "none"},
            "compiler_ranges": [{"start": 0x1000, "end": 0x2000, "toolchain": "mwcps2-3.0.1",
                                 "flags": ["-O3", "-sdatathreshold", "0"]}]}


def _check_with_c(net, pid):
    """An open function with saved C, and a range check over it that needs the judge to weigh its neighbours."""
    with net.store.tx() as db:
        db.execute("UPDATE projects SET config=? WHERE id=?", (json.dumps(_project_config()), pid))
        fn = db.execute("SELECT * FROM functions WHERE name='f'").fetchone()
        db.execute("INSERT INTO attempts(function_id,source,compiled,score,created_at) "
                   "VALUES(?,?,?,?,strftime('%s','now'))",
                   (fn["id"], "int f(int a) { return a + 1; }", 1, 999))
        cfg = json.loads(db.execute("SELECT config FROM projects WHERE id=?", (pid,)).fetchone()["config"])
        cfg["range_checks"] = [{"id": 1, "suggestion": 0, "toolchain": "mwcps2-3.0.1",
                                "flags": ["-O3", "-sdatathreshold", "0"], "origin": fn["vram"],
                                "origin_source": None, "spans": [[0x1000, 0x2000]], "status": "checking",
                                "evidence": {}, "tasks": [], "given_up": [], "range": None, "t": 0}]
        db.execute("UPDATE projects SET config=? WHERE id=?", (json.dumps(cfg), pid))
    return cfg["range_checks"][0]


def test_a_range_check_survives_compiler_slot_starvation(tmp_path, monkeypatch):
    """A compile whose WSL kill couldn't stop it holds its compiler slot for good. The worker's wait for a slot used
    to be for ever, silent, holding its run lock: every later recheck was dropped and the app's checks stalled until
    a restart. The wait is bounded now: the compile fails with why, the check waits, and the run finishes."""
    import decompnet.compiler as compiler_module
    import decompnet.project as project_module

    net, pid = _game(tmp_path, [("f", 10, "open")])
    check = _check_with_c(net, pid)
    monkeypatch.setattr(compiler_module, "SLOT_WAIT_SECONDS", 1)

    def compiler_config_stub(root, cfg):  # the pinned toolchain itself isn't the subject here
        return compiler_module.CompilerConfig(cmd=["cc", "{src}", "-o", "{obj}"], timeout=1, sandbox="none")

    monkeypatch.setattr(project_module, "compiler_config", compiler_config_stub)
    execs = []
    monkeypatch.setattr(compiler_module, "_exec", lambda *a, **kw: execs.append(a)
                        or pytest.fail("the compile ran although every slot was held"))
    held = []
    while compiler_module._SLOTS.acquire(blocking=False):  # every slot held, as a wedged WSL session leaves them
        held.append(True)
    try:
        assert held, "no slots to hold"
        started = time.monotonic()
        net.rangechecks.recheck("game", check["id"], background=False)
        took = time.monotonic() - started
        assert took < 60, f"the run took {took:.0f}s: the slot wait is not bounded"
        assert not execs, "the compile started without a slot"
        cfg = json.loads(net.store.one("SELECT config FROM projects WHERE id=?", pid)["config"])
        saved = next(c for c in cfg["range_checks"] if c["id"] == check["id"])
        assert saved["status"] == "waiting", saved
    finally:
        for _ in held:
            compiler_module._SLOTS.release()


def test_the_wsl_path_gets_the_overall_compile_cap(tmp_path, monkeypatch):
    """A project's own generous compile timeout must not hold a compiler slot past the overall limit on WSL either
    (the native path has had the cap; the WSL path is where wedged sessions hold slots)."""
    import decompnet.compiler as compiler_module
    from decompnet.compiler import CompilerConfig, compile_source

    seen = {}

    def wsl_run_stub(argv, cwd, timeout, **kw):
        seen["timeout"] = timeout
        return subprocess.CompletedProcess(argv, 1, "", "")

    monkeypatch.setattr(compiler_module.wsl, "run", wsl_run_stub)
    monkeypatch.setattr(compiler_module.limits, "compiler_time_limit", lambda: 300)
    cfg = CompilerConfig(cmd=["cc", "{src}", "-o", "{obj}"], timeout=4000, sandbox="none", wsl=True)
    result = compile_source(cfg, "", "int f(int a) { return a; }", trusted=True)
    assert not result.ok and seen["timeout"] == 300


@pytest.mark.skipif(sys.platform != "win32", reason="the kill is Windows' taskkill")
def test_stopping_a_process_tree_survives_a_hung_taskkill(tmp_path, monkeypatch):
    """taskkill walks the process tree and can itself hang on a wedged WSL session; stop_process_tree used to run
    it with no timeout, so the compile it was stopping held its compiler slot for good. The kill is bounded now,
    and the plain terminate falls back to killing the process directly."""
    from decompnet import hostenv

    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    killed = []

    def bounded_stub_run(argv, **kwargs):
        if "taskkill" in argv[0]:
            assert kwargs.get("timeout") == 10, "taskkill was not bounded"
            raise subprocess.TimeoutExpired(argv[0], 10)  # a real run raises this at its bound
        killed.append(argv)
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(hostenv.subprocess, "run", bounded_stub_run)
    started = time.monotonic()
    try:
        hostenv.stop_process_tree(proc)
    finally:
        if proc.poll() is None:
            proc.kill()
    assert time.monotonic() - started < 30, "stop_process_tree waited on a hung taskkill"
    assert proc.poll() is not None, "the process survived the stop"


def test_a_wsl_run_survives_a_pipe_nobody_closes(monkeypatch, tmp_path):
    """subprocess.run's timeout path killed wsl.exe and then read its pipes with no timeout at all: pipes the WSL
    host processes keep open after a wedged session held that read for ever, and with it the range-check worker's
    run lock (the stall came back on the fixed build right after a burst of -O3,p checks). Every wait in wsl.run is
    bounded now: stop the process, drain for a moment, close the pipes, and raise the timeout."""
    import decompnet.wsl as wsl_module
    from decompnet import hostenv

    monkeypatch.setattr(wsl_module, "_mount", "/mnt/")  # no real WSL in the test
    stops = []
    monkeypatch.setattr(hostenv, "stop_process_tree", lambda proc: stops.append(proc))

    class DeadPipeProc:
        """wsl.exe gone, its output pipes held open by an orphan."""

        def __init__(self):
            self.args = ["wsl", "-e", "sh", "script"]
            self.returncode = None
            self.stdout, self.stderr = io.BytesIO(), io.BytesIO()  # pipes an orphan keeps open
            self.calls: list = []

        def communicate(self, timeout=None):
            self.calls.append(timeout)
            if self.returncode is None:
                raise subprocess.TimeoutExpired(self.args, timeout)  # still running: the caller's timeout
            if timeout is None:
                time.sleep(60)  # the old code waited here for ever
            return b"", b""

        def kill(self):
            self.returncode = -9

    proc = DeadPipeProc()
    monkeypatch.setattr(wsl_module.subprocess, "Popen", lambda *a, **kw: proc)
    started = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        wsl_module.run(["mwccps2"], tmp_path, 0.5)
    assert time.monotonic() - started < 30, "wsl.run waited on a pipe nobody will close"
    assert stops == [proc], "the process was never stopped"
    assert None not in proc.calls, "an unbounded read remains in wsl.run"
