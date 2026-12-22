import os
import subprocess
import sys
import time

from corvard import control


def test_classify_recognises_web_app_and_worker():
    assert control.classify([r"C:\w\.venv\Scripts\python.exe", "-m", "corvard"]) == "web app"
    assert control.classify(["python", "-m", "corvard", "--no-browser"]) == "web app"
    assert control.classify(["python", "-m", "celery", "-A", "corvard.worker", "worker", "--pool=threads"]) == "worker"


def test_classify_ignores_control_commands_and_other_programs():
    assert control.classify(["python", "-m", "corvard", "stop"]) is None
    assert control.classify(["python", "-m", "corvard", "takeover"]) is None
    assert control.classify(["python", "-m", "celery", "-A", "otherapp", "worker"]) is None
    assert control.classify(["cmd.exe", "/c", "start_windows.bat"]) is None
    assert control.classify([]) is None


def test_stop_all_kills_a_running_worker_lookalike(tmp_path):
    # A process whose command line looks like a Corvard worker, plus a child
    # standing in for a scanning tool. Both must die.
    script = tmp_path / "fake_worker.py"
    script.write_text(
        "import subprocess, sys, time\n"
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "time.sleep(60)\n"
    )
    proc = subprocess.Popen([sys.executable, str(script), "celery", "-A", "corvard.worker", "worker"])
    time.sleep(1.0)
    import psutil

    child_pids = [c.pid for c in psutil.Process(proc.pid).children(recursive=True)]
    assert child_pids
    stopped = control.stop_all(verbose=False)
    assert stopped >= 1
    proc.wait(timeout=10)
    for pid in child_pids:
        assert not psutil.pid_exists(pid) or psutil.Process(pid).status() == psutil.STATUS_ZOMBIE
