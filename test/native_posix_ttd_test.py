#!/usr/bin/env python3

import os
from pathlib import Path
import re
import subprocess
import struct
import sys
import tempfile


def run(command: list[str], *, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, check=False, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)



def make_macos_fixture(path: Path) -> None:
    code = bytes(
        [
            0x0F, 0x31,                               # rdtsc
            0xB8, 0x04, 0x00, 0x00, 0x02,             # mov eax, 0x2000004 (write)
            0xBF, 0x01, 0x00, 0x00, 0x00,             # mov edi, 1
            0x48, 0x8D, 0x35, 0x13, 0x00, 0x00, 0x00, # lea rsi, [rip + message]
            0xBA, 0x06, 0x00, 0x00, 0x00,             # mov edx, 6
            0x0F, 0x05,                               # syscall
            0xB8, 0x01, 0x00, 0x00, 0x02,             # mov eax, 0x2000001 (exit)
            0xBF, 0x07, 0x00, 0x00, 0x00,             # mov edi, 7
            0x0F, 0x05,                               # syscall
            *b"hello\n",
        ]
    )
    base = 0x100000000
    code_offset = 32 + 72 + 16 + 168
    header = struct.pack("<8I", 0xFEEDFACF, 0x01000007, 0, 2, 2, 72 + 16 + 168, 0, 0)
    segment = struct.pack(
        "<II16sQQQQIIII",
        0x19,
        72,
        b"__TEXT".ljust(16, b"\0"),
        base,
        0x1000,
        0,
        code_offset + len(code),
        5,
        5,
        0,
        0,
    )
    thread = struct.pack("<4I", 5, 16 + 168, 4, 168 // 4)
    registers = [0] * 21
    registers[16] = base + code_offset
    path.write_bytes(header + segment + thread + struct.pack("<21Q", *registers) + code)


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
        env["EMULATOR_UNICORN"] = "1"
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
        if (
            manifest.returncode
            or "replay=deterministic-v1" not in manifest.stdout
            or "nondeterministic_inputs=native-inputs-v1" not in manifest.stdout
            or "checkpoint_state=linux-complete-v1" not in manifest.stdout
        ):
            raise AssertionError(f"manifest query failed\nstdout:\n{manifest.stdout}\nstderr:\n{manifest.stderr}")
        images = run([str(inspect), str(trace), "images"])
        if images.returncode or str(fixture).encode().hex() not in images.stdout or "504154483d" not in images.stdout:
            raise AssertionError(f"process image query failed\nstdout:\n{images.stdout}\nstderr:\n{images.stderr}")

        replayed = run(
            [
                str(analyzer),
                "--root",
                str(emulation_root),
                "--ttd-replay",
                str(trace),
                str(fixture),
            ],
            env=env,
        )
        if replayed.returncode != 0 or "TTD replay verified" not in replayed.stdout:
            raise AssertionError(
                f"deterministic replay failed with {replayed.returncode}\n"
                f"stdout:\n{replayed.stdout}\nstderr:\n{replayed.stderr}"
            )

        macos_fixture = root / "exit7.macho"
        macos_trace = root / "macos.sogttd"
        macos_root = root / "macos-root"
        macos_root.mkdir()
        make_macos_fixture(macos_fixture)
        macos_env = env.copy()
        macos_env.pop("EMULATOR_LINUX", None)
        macos_env["EMULATOR_MACOS"] = "1"
        macos_recorded = run(
            [
                str(analyzer),
                "--root",
                str(macos_root),
                "--guest-application",
                "/sample",
                "--ttd-record",
                str(macos_trace),
                "--ttd-checkpoint-interval",
                "2",
                "--ttd-max-instructions",
                "100000",
                str(macos_fixture),
            ],
            env=macos_env,
        )
        if macos_recorded.returncode != 0 or "Process 100 exit status: 7" not in macos_recorded.stdout:
            raise AssertionError(
                f"macOS recording failed with {macos_recorded.returncode}\n"
                f"stdout:\n{macos_recorded.stdout}\nstderr:\n{macos_recorded.stderr}"
            )
        macos_manifest = run([str(inspect), str(macos_trace), "manifest"])
        if (
            macos_manifest.returncode
            or "replay=deterministic-v1" not in macos_manifest.stdout
            or "nondeterministic_inputs=native-inputs-v1" not in macos_manifest.stdout
            or "checkpoint_state=macos-complete-v1" not in macos_manifest.stdout
        ):
            raise AssertionError(
                f"macOS manifest query failed\nstdout:\n{macos_manifest.stdout}\n"
                f"stderr:\n{macos_manifest.stderr}"
            )
        macos_replayed = run(
            [
                str(analyzer),
                "--root",
                str(macos_root),
                "--guest-application",
                "/sample",
                "--ttd-replay",
                str(macos_trace),
                str(macos_fixture),
            ],
            env=macos_env,
        )
        if macos_replayed.returncode != 0 or "TTD replay verified" not in macos_replayed.stdout:
            raise AssertionError(
                f"macOS deterministic replay failed with {macos_replayed.returncode}\n"
                f"stdout:\n{macos_replayed.stdout}\nstderr:\n{macos_replayed.stderr}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
