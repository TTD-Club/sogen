#!/usr/bin/env python3

import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def run(command: list[str], *, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, check=False, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)


def main() -> int:
    if len(sys.argv) != 4:
        raise SystemExit("usage: native_posix_ttd_test.py ANALYZER TTD_INSPECT LINUX_FIXTURE")
    analyzer, inspect, fixture = map(Path, sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix="sogen-native-ttd-") as temporary:
        root = Path(temporary)
        trace = root / "linux.sogttd"
        emulation_root = root / "root"
        emulation_root.mkdir()
        env = os.environ.copy()
        env["EMULATOR_LINUX"] = "1"
        recorded = run(
            [
                str(analyzer),
                "--root",
                str(emulation_root),
                "--ttd-record",
                str(trace),
                "--ttd-checkpoint-interval",
                "2",
                "--ttd-max-instructions",
                "100000",
                str(fixture),
            ],
            env=env,
        )
        if recorded.returncode != 0 or "Process 1 exit status: 42" not in recorded.stdout:
            raise AssertionError(f"recording failed with {recorded.returncode}\nstdout:\n{recorded.stdout}\nstderr:\n{recorded.stderr}")
        if not trace.is_file() or trace.stat().st_size == 0:
            raise AssertionError("native Linux TTD trace was not created")

        summary = run([str(inspect), str(trace)])
        if summary.returncode:
            raise AssertionError(f"summary failed\nstdout:\n{summary.stdout}\nstderr:\n{summary.stderr}")
        if "platform      linux" not in summary.stdout:
            raise AssertionError(summary.stdout)
        events = re.search(r"^events\s+(\d+)$", summary.stdout, re.MULTILINE)
        checkpoints = re.search(r"^checkpoints\s+(\d+)$", summary.stdout, re.MULTILINE)
        if not events or int(events.group(1)) == 0:
            raise AssertionError(summary.stdout)
        if not checkpoints or int(checkpoints.group(1)) < 2:
            raise AssertionError(summary.stdout)

        syscalls = run([str(inspect), str(trace), "syscalls"])
        if syscalls.returncode or "exit" not in syscalls.stdout:
            raise AssertionError(f"syscall query failed\nstdout:\n{syscalls.stdout}\nstderr:\n{syscalls.stderr}")
        manifest = run([str(inspect), str(trace), "manifest"])
        if manifest.returncode or "replay=history-only" not in manifest.stdout:
            raise AssertionError(f"manifest query failed\nstdout:\n{manifest.stdout}\nstderr:\n{manifest.stderr}")
        images = run([str(inspect), str(trace), "images"])
        if images.returncode or str(fixture).encode().hex() not in images.stdout or "504154483d" not in images.stdout:
            raise AssertionError(f"process image query failed\nstdout:\n{images.stdout}\nstderr:\n{images.stderr}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
