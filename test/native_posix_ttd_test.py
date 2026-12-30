#!/usr/bin/env python3

import json
import os
from pathlib import Path
import re
import subprocess
import socket
import struct
import sys
import threading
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



def mov_imm(register: int, value: int) -> bytes:
    return bytes((0x48 | (register >= 8), 0xB8 + (register & 7))) + struct.pack("<Q", value)


def mov_reg(destination: int, source: int) -> bytes:
    rex = 0x48 | (4 if source >= 8 else 0) | (1 if destination >= 8 else 0)
    return bytes((rex, 0x89, 0xC0 | ((source & 7) << 3) | (destination & 7)))


def native_call(number: int, arguments: tuple[int | tuple[str, int], ...], *, save: int | None = None) -> bytes:
    code = bytearray(mov_imm(0, number))
    for register, argument in zip((7, 6, 2, 10, 8, 9), arguments):
        if isinstance(argument, tuple):
            code.extend(mov_reg(register, argument[1]))
        else:
            code.extend(mov_imm(register, argument))
    code.extend(b"\x0f\x05")
    if save is not None:
        code.extend(mov_reg(save, 0))
    return bytes(code)


def make_network_fixture(path: Path, platform: str, tcp_port: int, *, ipv6: bool = False) -> None:
    if platform == "linux":
        base, code_address, data_address = 0x400000, 0x401000, 0x402000
        unix = lambda number: number
        calls = {
            "socket": 41, "sendto": 44, "recvfrom": 45, "connect": 42, "write": 1,
            "poll": 7, "epoll_create1": 291, "epoll_ctl": 233, "epoll_wait": 232, "exit": 60,
        }
        domain = 10 if ipv6 else 2
        sockaddr = (
            (lambda ip, port: struct.pack("<H", 10) + struct.pack(">H", port) + struct.pack("<I", 0)
             + socket.inet_pton(socket.AF_INET6, ip) + struct.pack("<I", 0))
            if ipv6 else
            (lambda ip, port: struct.pack("<H", 2) + struct.pack(">H", port) + socket.inet_aton(ip) + b"\0" * 8)
        )
    else:
        base, data_address = 0x100000000, 0x100001000
        unix = lambda number: 0x2000000 | number
        calls = {
            "socket": 97, "sendto": 133, "recvfrom": 29, "connect": 98, "write": 4,
            "poll": 230, "kqueue": 362, "kevent": 363, "exit": 1,
        }
        domain = 30 if ipv6 else 2
        sockaddr = (
            (lambda ip, port: bytes((28, 30)) + struct.pack(">H", port) + struct.pack("<I", 0)
             + socket.inet_pton(socket.AF_INET6, ip) + struct.pack("<I", 0))
            if ipv6 else
            (lambda ip, port: bytes((16, 2)) + struct.pack(">H", port) + socket.inet_aton(ip) + b"\0" * 8)
        )

    query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06replay\x04test\x00\x00\x01\x00\x01"
    address_size = 28 if ipv6 else 16
    dns_address = data_address
    tcp_address = dns_address + address_size
    query_address = tcp_address + address_size
    receive_address = query_address + len(query)
    tcp_payload = receive_address + 512
    poll_address = tcp_payload + 4
    readiness_change = poll_address + 8
    if platform == "linux":
        change = struct.pack("<IQ", 1, 4)
        readiness_event = readiness_change + len(change)
        readiness_timeout = readiness_event + 12
        readiness_data = change + bytes(12) + struct.pack("<qq", 1, 0)
    else:
        change = struct.pack("<QhHIqQ", 4, -1, 0x11, 0, 0, 0x55)
        readiness_event = readiness_change + len(change)
        readiness_timeout = readiness_event + 32
        readiness_zero_timeout = readiness_timeout + 16
        readiness_data = change + bytes(32) + struct.pack("<qq", 1, 0) + bytes(16)
    data = (
        sockaddr("2001:db8::53" if ipv6 else "10.0.2.3", 53)
        + sockaddr("::1" if ipv6 else "127.0.0.1", tcp_port)
        + query
        + bytes(512)
        + b"\xab\xcdTT"
        + struct.pack("<ihh", 4, 1, 0)
        + readiness_data
    )

    code = bytearray()
    code.extend(native_call(unix(calls["socket"]), (domain, 2, 0), save=12))
    code.extend(native_call(unix(calls["sendto"]), (("reg", 12), query_address, len(query), 0, dns_address, address_size)))
    code.extend(native_call(unix(calls["recvfrom"]), (("reg", 12), receive_address, 512, 0, 0, 0)))
    code.extend(native_call(unix(calls["socket"]), (domain, 1, 0), save=13))
    code.extend(native_call(unix(calls["connect"]), (("reg", 13), tcp_address, address_size)))
    code.extend(native_call(unix(calls["write"]), (("reg", 13), tcp_payload, 4)))
    if platform == "linux":
        code.extend(native_call(unix(calls["epoll_create1"]), (0,), save=14))
        code.extend(native_call(unix(calls["epoll_ctl"]), (("reg", 14), 1, ("reg", 13), readiness_change)))
        code.extend(native_call(unix(calls["epoll_wait"]), (("reg", 14), readiness_event, 1, 1000)))
    else:
        code.extend(native_call(unix(calls["kqueue"]), (), save=14))
        code.extend(native_call(
            unix(calls["kevent"]),
            (("reg", 14), readiness_change, 1, readiness_event, 1, readiness_timeout),
        ))
        code.extend(native_call(
            unix(calls["kevent"]),
            (("reg", 14), 0, 0, readiness_event, 1, readiness_zero_timeout),
        ))
        unexpected_ready = native_call(unix(calls["exit"]), (18,))
        code.extend(b"\x48\x85\xc0\x74" + bytes((len(unexpected_ready),)) + unexpected_ready)
    code.extend(native_call(unix(calls["poll"]), (poll_address, 1, 1000)))
    code.extend(native_call(unix(calls["recvfrom"]), (("reg", 13), receive_address, 512, 0, 0, 0)))
    code.extend(native_call(unix(calls["exit"]), (17,)))

    if platform == "linux":
        header = bytearray(64)
        header[:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
        struct.pack_into("<HHIQQQIHHHHHH", header, 16, 2, 62, 1, code_address, 64, 0, 0, 64, 56, 1, 0, 0, 0)
        file_size = 0x2000 + len(data)
        program = struct.pack("<IIQQQQQQ", 1, 7, 0, base, base, file_size, file_size, 0x1000)
        path.write_bytes(header + program + bytes(0x1000 - 120) + code + bytes(0x1000 - len(code)) + data)
    else:
        code_offset = 32 + 72 + 16 + 168
        code_address = base + code_offset
        file_size = 0x1000 + len(data)
        header = struct.pack("<8I", 0xFEEDFACF, 0x01000007, 0, 2, 2, 72 + 16 + 168, 0, 0)
        segment = struct.pack(
            "<II16sQQQQIIII", 0x19, 72, b"__TEXT".ljust(16, b"\0"),
            base, 0x2000, 0, file_size, 7, 7, 0, 0,
        )
        thread = struct.pack("<4I", 5, 16 + 168, 4, 168 // 4)
        registers = [0] * 21
        registers[16] = code_address
        prefix = header + segment + thread + struct.pack("<21Q", *registers) + code
        path.write_bytes(prefix + bytes(0x1000 - len(prefix)) + data)



def make_child_network_fixture(path: Path, platform: str) -> None:
    if platform == "linux":
        base, code_address, data_address = 0x400000, 0x401000, 0x402000
        unix = lambda number: number
        calls = {"fork": 57, "socket": 41, "sendto": 44, "recvfrom": 45, "exit": 60}
        sockaddr = struct.pack("<H", 2) + struct.pack(">H", 53) + socket.inet_aton("10.0.2.3") + bytes(8)
        branch = b"\x48\x85\xc0\x0f\x85"  # test rax, rax; jnz parent
    else:
        base, data_address = 0x100000000, 0x100001000
        unix = lambda number: 0x2000000 | number
        calls = {"fork": 2, "socket": 97, "sendto": 133, "recvfrom": 29, "exit": 1}
        sockaddr = bytes((16, 2)) + struct.pack(">H", 53) + socket.inet_aton("10.0.2.3") + bytes(8)
        branch = b"\x48\x85\xd2\x0f\x84"  # test rdx, rdx; jz parent
    query = b"\x56\x78\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05child\x04test\x00\x00\x01\x00\x01"
    query_address = data_address + len(sockaddr)
    receive_address = query_address + len(query)
    child = bytearray()
    child.extend(native_call(unix(calls["socket"]), (2, 2, 0), save=12))
    child.extend(native_call(
        unix(calls["sendto"]), (("reg", 12), query_address, len(query), 0, data_address, len(sockaddr))
    ))
    child.extend(native_call(unix(calls["recvfrom"]), (("reg", 12), receive_address, 512, 0, 0, 0)))
    child.extend(native_call(unix(calls["exit"]), (17,)))
    code = bytearray(native_call(unix(calls["fork"]), ()))
    code.extend(branch)
    code.extend(struct.pack("<i", len(child)))
    code.extend(child)
    code.extend(native_call(unix(calls["exit"]), (19,)))
    data = sockaddr + query + bytes(512)
    if platform == "linux":
        header = bytearray(64)
        header[:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
        struct.pack_into("<HHIQQQIHHHHHH", header, 16, 2, 62, 1, code_address, 64, 0, 0, 64, 56, 1, 0, 0, 0)
        file_size = 0x2000 + len(data)
        program = struct.pack("<IIQQQQQQ", 1, 7, 0, base, base, file_size, file_size, 0x1000)
        path.write_bytes(header + program + bytes(0x1000 - 120) + code + bytes(0x1000 - len(code)) + data)
    else:
        code_offset = 32 + 72 + 16 + 168
        code_address = base + code_offset
        file_size = 0x1000 + len(data)
        header = struct.pack("<8I", 0xFEEDFACF, 0x01000007, 0, 2, 2, 72 + 16 + 168, 0, 0)
        segment = struct.pack(
            "<II16sQQQQIIII", 0x19, 72, b"__TEXT".ljust(16, b"\0"),
            base, 0x2000, 0, file_size, 7, 7, 0, 0,
        )
        thread = struct.pack("<4I", 5, 16 + 168, 4, 168 // 4)
        registers = [0] * 21
        registers[16] = code_address
        prefix = header + segment + thread + struct.pack("<21Q", *registers) + code
        path.write_bytes(prefix + bytes(0x1000 - len(prefix)) + data)

class NetworkPeer:
    def __init__(
        self, exchanges: int, family: int = socket.AF_INET, *, tcp_exchanges: int | None = None,
    ):
        self.family = family
        loopback = "::1" if family == socket.AF_INET6 else "127.0.0.1"
        self.udp = socket.socket(family, socket.SOCK_DGRAM)
        self.udp.bind((loopback, 0))
        self.tcp = socket.socket(family, socket.SOCK_STREAM)
        self.tcp.bind((loopback, 0))
        self.tcp.listen()
        self.udp_port = self.udp.getsockname()[1]
        self.tcp_port = self.tcp.getsockname()[1]
        self.errors: list[BaseException] = []
        self.threads = [
            threading.Thread(target=self._serve_udp, args=(exchanges,), daemon=True),
            threading.Thread(
                target=self._serve_tcp,
                args=(exchanges if tcp_exchanges is None else tcp_exchanges,),
                daemon=True,
            ),
        ]
        for thread in self.threads:
            thread.start()

    def _serve_udp(self, exchanges: int) -> None:
        try:
            self.udp.settimeout(15)
            for _ in range(exchanges):
                query, peer = self.udp.recvfrom(2048)
                response = bytearray(query)
                response[2:4] = b"\x81\x80"
                self.udp.sendto(response, peer)
        except BaseException as error:
            self.errors.append(error)

    def _serve_tcp(self, exchanges: int) -> None:
        try:
            self.tcp.settimeout(15)
            for _ in range(exchanges):
                connection, _ = self.tcp.accept()
                with connection:
                    connection.settimeout(15)
                    request = connection.recv(2048)
                    connection.sendall(b"reply:" + request)
        except BaseException as error:
            self.errors.append(error)

    def finish(self) -> None:
        for thread in self.threads:
            thread.join(timeout=16)
        self.udp.close()
        self.tcp.close()
        if any(thread.is_alive() for thread in self.threads) or self.errors:
            raise AssertionError(f"network peer did not complete: {self.errors}")


def check_network_trace(inspect: Path, trace: Path, platform: str) -> None:
    manifest = run([str(inspect), str(trace), "manifest"])
    for expected in (
        f"platform={platform}",
        "network=egress",
        "network_events=native-network-v1",
        "input_fingerprint=native-x64-v2",
    ):
        if expected not in manifest.stdout:
            raise AssertionError(f"missing {expected!r} in manifest:\n{manifest.stdout}")
    queried = run([str(inspect), str(trace), "network"])
    if queried.returncode:
        raise AssertionError(f"network query failed\nstdout:\n{queried.stdout}\nstderr:\n{queried.stderr}")
    events = [json.loads(line) for line in queried.stdout.splitlines()]
    actions = {event["action"] for event in events}
    if not {"sendto", "recvfrom", "connect", "send"} <= actions:
        raise AssertionError(f"incomplete {platform} network events: {events}")
    if not any(event.get("hostname") == "replay.test" for event in events):
        raise AssertionError(f"missing {platform} DNS intent: {events}")

def check_blocked_trace(inspect: Path, trace: Path, platform: str) -> None:
    queried = run([str(inspect), str(trace), "network"])
    if queried.returncode:
        raise AssertionError(f"{platform} blocked network query failed: {queried.stderr}")
    events = [json.loads(line) for line in queried.stdout.splitlines()]
    if not any(event["action"] in {"sendto", "connect"} and event["blocked"] for event in events):
        raise AssertionError(f"missing {platform} blocked network intent: {events}")

def check_child_network_trace(inspect: Path, trace: Path, platform: str) -> None:
    queried = run([str(inspect), str(trace), "network"])
    if queried.returncode:
        raise AssertionError(f"{platform} child network query failed: {queried.stderr}")
    events = [json.loads(line) for line in queried.stdout.splitlines()]
    if not any(event["action"] == "sendto" and event.get("hostname") == "child.test" for event in events):
        raise AssertionError(f"missing {platform} child network intent: {events}")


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
        macos_env["EMULATOR_UNICORN_TCG_BUFFER_MB"] = "64"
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

        peer = NetworkPeer(exchanges=2)
        ipv6_peer = NetworkPeer(exchanges=2, family=socket.AF_INET6)
        child_peer = NetworkPeer(exchanges=2, tcp_exchanges=0)
        linux_network_fixture = root / "linux-network"
        macos_network_fixture = root / "macos-network.macho"
        linux_ipv6_fixture = root / "linux-network-v6"
        macos_ipv6_fixture = root / "macos-network-v6.macho"
        make_network_fixture(linux_network_fixture, "linux", 18080)
        make_network_fixture(macos_network_fixture, "macos", peer.tcp_port)
        make_network_fixture(linux_ipv6_fixture, "linux", 18081, ipv6=True)
        make_network_fixture(macos_ipv6_fixture, "macos", ipv6_peer.tcp_port, ipv6=True)
        linux_child_fixture = root / "linux-child-network"
        macos_child_fixture = root / "macos-child-network.macho"
        make_child_network_fixture(linux_child_fixture, "linux")
        make_child_network_fixture(macos_child_fixture, "macos")
        network_runs = (
            (
                "linux-v4", "linux", env, emulation_root, linux_network_fixture,
                root / "linux-network.sogttd",
                ["--port-map", "18080", str(peer.tcp_port)],
                f"127.0.0.1:{peer.udp_port}", "Process 1 exit status: 17",
            ),
            (
                "macos-v4", "macos", macos_env, macos_root, macos_network_fixture,
                root / "macos-network.sogttd",
                ["--guest-application", "/network-sample"],
                f"127.0.0.1:{peer.udp_port}", "Process 100 exit status: 17",
            ),
            (
                "linux-v6", "linux", env, emulation_root, linux_ipv6_fixture,
                root / "linux-network-v6.sogttd",
                ["--port-map", "18081", str(ipv6_peer.tcp_port)],
                f"[::1]:{ipv6_peer.udp_port}", "Process 1 exit status: 17",
            ),
            (
                "macos-v6", "macos", macos_env, macos_root, macos_ipv6_fixture,
                root / "macos-network-v6.sogttd",
                ["--guest-application", "/network-sample-v6"],
                f"[::1]:{ipv6_peer.udp_port}", "Process 100 exit status: 17",
            ),
        )
        for label, platform, platform_env, platform_root, sample, network_trace, platform_args, dns_proxy, expected_exit in network_runs:
            report = root / f"{label}-network.jsonl"
            pcap = root / f"{label}-network.pcap"
            command = [
                str(analyzer),
                "--root", str(platform_root),
                "--verbose",
                "--network", "egress",
                "--dns-proxy", dns_proxy,
                "--network-report", str(report),
                "--network-pcap", str(pcap),
                "--ttd-record", str(network_trace),
                "--ttd-checkpoint-interval", "5",
                "--ttd-max-instructions", "100000",
                *platform_args,
                str(sample),
            ]
            result = run(command, env=platform_env)
            if result.returncode or expected_exit not in result.stdout:
                raise AssertionError(
                    f"{label} network recording failed with {result.returncode}\n"
                    f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
                )
            if pcap.stat().st_size <= 24 or '"hostname":"replay.test"' not in report.read_text():
                raise AssertionError(f"{label} network sidecars are incomplete")
            check_network_trace(inspect, network_trace, platform)

        child_runs: list[tuple[str, dict[str, str], Path, Path, Path, list[str]]] = [
            ("linux", env, emulation_root, linux_child_fixture, root / "linux-child.sogttd", []),
            ("macos", macos_env, macos_root, macos_child_fixture, root / "macos-child.sogttd",
             ["--guest-application", "/child-network"]),
        ]
        child_traces: list[tuple[str, dict[str, str], Path, Path, Path, list[str]]] = []
        for platform, platform_env, platform_root, sample, root_trace, extra_args in child_runs:
            result = run(
                [
                    str(analyzer),
                    "--root", str(platform_root),
                    "--network", "egress",
                    "--dns-proxy", f"127.0.0.1:{child_peer.udp_port}",
                    "--ttd-record", str(root_trace),
                    "--ttd-checkpoint-interval", "5",
                    "--ttd-max-instructions", "100000",
                    *extra_args,
                    str(sample),
                ],
                env=platform_env,
            )
            if result.returncode or "exit status: 17" not in result.stdout or "exit status: 19" not in result.stdout:
                raise AssertionError(
                    f"{platform} child network recording failed\n"
                    f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
                )
            children = list(root.glob(f"{root_trace.stem}.pid-*{root_trace.suffix}"))
            if len(children) != 1:
                raise AssertionError(f"{platform} produced {len(children)} child traces")
            check_child_network_trace(inspect, children[0], platform)
            child_traces.append((platform, platform_env, platform_root, sample, children[0], extra_args))

        peer.finish()
        ipv6_peer.finish()
        child_peer.finish()
        for label, platform, platform_env, platform_root, sample, network_trace, _platform_args, _dns_proxy, _ in network_runs:
            replay_args = (
                ["--guest-application", "/network-sample-v6" if label.endswith("-v6") else "/network-sample"]
                if platform == "macos" else []
            )
            result = run(
                [
                    str(analyzer),
                    "--root", str(platform_root),
                    "--ttd-replay", str(network_trace),
                    *replay_args,
                    str(sample),
                ],
                env=platform_env,
            )
            if result.returncode or "TTD replay verified" not in result.stdout:
                raise AssertionError(
                    f"{platform} offline network replay failed with {result.returncode}\n"
                    f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
                )

        for platform, platform_env, platform_root, sample, child_trace, replay_args in [*child_runs, *child_traces]:
            replayed_child = run(
                [
                    str(analyzer),
                    "--root", str(platform_root),
                    "--ttd-replay", str(child_trace),
                    *replay_args,
                    str(sample),
                ],
                env=platform_env,
            )
            if replayed_child.returncode or "TTD replay verified" not in replayed_child.stdout:
                raise AssertionError(
                    f"{platform} process-tree replay failed for {child_trace.name}\n"
                    f"stdout:\n{replayed_child.stdout}\nstderr:\n{replayed_child.stderr}"
                )

        for platform, platform_env, platform_root, sample, extra_args in (
            ("linux", env, emulation_root, linux_network_fixture, []),
            ("macos", macos_env, macos_root, macos_network_fixture,
             ["--guest-application", "/network-sample"]),
        ):
            blocked_trace = root / f"{platform}-blocked.sogttd"
            blocked = run(
                [
                    str(analyzer),
                    "--root", str(platform_root),
                    "--network", "offline",
                    "--ttd-record", str(blocked_trace),
                    "--ttd-checkpoint-interval", "5",
                    "--ttd-max-instructions", "100000",
                    *extra_args,
                    str(sample),
                ],
                env=platform_env,
            )
            if blocked.returncode:
                raise AssertionError(
                    f"{platform} blocked network recording failed\n"
                    f"stdout:\n{blocked.stdout}\nstderr:\n{blocked.stderr}"
                )
            check_blocked_trace(inspect, blocked_trace, platform)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
