from pathlib import Path

import corvard


def test_version_file_matches_package():
    # start_windows.bat shows VERSION in the window title; keep it in sync.
    v = (Path(__file__).resolve().parents[1] / "VERSION").read_text().strip()
    assert v == corvard.__version__
