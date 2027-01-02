# Checkpointed TTD proof of concept

This is an experimental trace in `windows-analyzer`, based on Sogen's own
serialized snapshots, instruction counter, and Unicorn write hooks. It is not a Microsoft
TTD `.run` file and is not yet a Binary Ninja debug adapter.

## Python API

The `sogen.ttd` module (built with the Python bindings, `SOGEN_ENABLE_PYTHON_BINDINGS`) records, queries, and
replays the same traces as the CLI below; traces recorded by either replay in the other.

```python
import sogen
from sogen import ttd

# An emulator for recording or replay: Unicorn, the relative clock, the CPUID results traces depend on, and a UI whose
# window events a recording logs and a replay delivers again (headless=True for no window).
# Takes the keyword arguments of sogen.windows.create_application (emulation_root, registry_directory, ...).
emu = ttd.create_emulator("c:/sample.exe", emulation_root="root")
trace = ttd.record(emu, "sample.sogttd", checkpoint_interval=500_000)
# Records faster (light=True): only what a replay needs, without the guest's accesses. See "Light recordings".
# trace = ttd.record(emu, "sample.sogttd", light=True)
# trace.attach_indexer([ttd.create_emulator("c:/sample.exe", emulation_root="root")])

# Offline queries; positions are instruction numbers (position N is the state after instruction N).
with ttd.Trace("sample.sogttd") as trace:
    for event in trace.accesses(0x140005000, 8, kinds=ttd.WRITE | ttd.HOST_WRITE):
        print(event.position, hex(event.ip), event.data.hex())
    store = trace.next_access(0x140005000, 8, position=1000, kinds=ttd.WRITE)
    load = trace.previous_access(0x140005000, 8, position=store.position, kinds=ttd.READ)
    for entry in trace.history(0x140005000, 8):   # value after each access, None where unknown
        print(entry.event.position, entry.value)
    executes = trace.events(kinds=ttd.EXECUTE)      # iterator; event.data holds the instruction bytes
    hits = trace.self_modifying_code()

    print(trace.manifest)  # {'backend': ..., 'cpuid': '1', 'emulation_root': ..., 'tool': 'sogen.ttd', ...}

    # Every dispatched syscall: position, id, name, result (RAX), and the events its handler produced.
    for syscall in trace.syscalls:
        if syscall.name == "NtCreateFile" and syscall.result != 0:
            print(hex(syscall.position), hex(syscall.result))
    # With its registers (None in older traces): r10, rdx, r8, r9, rsp, and RAX where the thread went on.
    waits = [s for s in trace.syscalls if s.name == "NtWaitForSingleObject" and s.resume_result == 0x102]

    # Modules (name, path, base, size, load/unload positions) and threads, for symbolization and per-thread views.
    module = trace.module_at(store.ip, store.position)  # Module or None
    thread = trace.thread_at(store.position)             # id of the thread executing that instruction
    print(trace.thread_switches, trace.thread_names)
    main_executes = trace.events(kinds=ttd.EXECUTE, thread=trace.thread_switches[0].thread_id)

    # Exports, recorded at each module load: name addresses and find the calls of a function (execute events of
    # its first instruction while its module was mapped; "module!name" or just "name", module case-insensitive).
    print(trace.symbol(store.ip, store.position))   # "sample.exe+0x1234", "kernel32.dll!VirtualQuery+0x5", or None
    for call in trace.calls("ntdll!NtCreateFile", start=0, end=None):
        print(call.position, trace.thread_at(call.position))
    module, export = trace.find_exports("kernel32!CreateFileW")[0]   # address: module.base + export.rva
    # A forwarded export names its target (export.forwarder, e.g. "ntdll.dll!RtlAllocateHeap" for kernel32's
    # HeapAlloc), and calls() of it are the target's calls while both modules are mapped.

    # By address, with the instruction that led there (call site) and the matching return (cpu_at there shows the
    # return value): the return is the first ret that reads the stack slot the call pushed. ~0.3 ms per call.
    for call in trace.calls_to(module.base + export.rva):
        print(call.position, hex(call.site), call.entry_position, call.return_position, call.is_call)
    # Where indirect calls (and jumps) in address ranges went, from the execute events alone (~1 s for every module of
    # test-sample, 175k executed branches); faulting branches are left out.
    for branch in trace.indirect_branches([(module.base, module.size)], jumps=True):
        print(hex(branch.site), "->", hex(branch.target), branch.hits)
    # Exceptions the system dispatched to user mode (faults, breakpoints, single steps; not RaiseException, which
    # ntdll dispatches in user mode), from the records the dispatch wrote to the stack.
    for exception in trace.exceptions():
        print(exception.position, exception.raise_position, hex(exception.code), hex(exception.address))
    print(trace.id, trace.version, module.machine)     # recording id (survives copies), format version, PE machine

    # The CPU and memory at a position without an emulated process (~6 ms cold): registers from the nearest register
    # snapshot, then at most 25,000 instructions replayed on a standalone CPU fed the recorded reads and verified
    # against the recording. Like a debugger, the state is the one the next instruction starts from; it differs from
    # Replay.seek only right before a thread switch, where cpu_at already has the next thread's registers.
    cpu = trace.cpu_at(store.position)
    rsp = cpu.read_register(sogen.Register.rsp)
    xmm0 = cpu.read_register_bytes(sogen.Register.xmm0)
    stack = trace.memory_at(store.position, rsp, 64)  # each byte from the nearest access showing it; None if none does
    data = trace.read_memory(store.position, rsp, 8)  # bytes, or ValueError when a byte is unknown
    # Many positions at once (CpuViews in the order given): each snapshot interval replays once for all its positions,
    # e.g. arguments and return values of every call: [p for c in calls for p in (c.entry_position, c.return_position)].
    cpus = trace.cpu_at_many([call.entry_position for call in trace.calls_to(module.base + export.rva)])

    # Replay from the trace alone: no emulator, program, emulation root or registry.
    player = ttd.Replay(trace)
    player.seek(store.position)                     # also seeks backwards; run_to moves forward
    rsp = player.read_register(sogen.Register.rsp)
    stack = player.read_memory(rsp, 64)
    strings = player.strings()                      # the scans below work too, and leave the position as it is
    # This guest cannot be changed or run on. fork brings an emulator to the position for that, which needs the
    # recording's emulation root, files and registry, and returns its Replay:
    #   fork = player.fork(ttd.create_emulator("c:/sample.exe", emulation_root="root")); fork.emulator.start(1000)

    # Replay on an emulator: every recorded event is verified on the way; ttd.DivergenceError (a RuntimeError) names the first
    # divergence. Syscalls whose live writes or result differ (a network answer, a missing file) and host writes with
    # other live bytes take the recorded ones (result.substituted_inputs counts them) unless Replay(..., strict=True).
    # DLLs, NLS tables and other files the guest mapped are opened with their recorded contents where the root lacks
    # them or has other versions (also counted), so a replay does not need the recording's DLLs. Nor does it need
    # the program with create_emulator(..., trace=trace); add load_registry=False to leave out the registry hives too.
    # Other files and folders the guest opened get an empty stand-in where the root lacks them (counted too).
    # Opens the recording saw fail fail again, also where the root has the file.
    # An emulation root then only needs the folders of its drives, such as filesys/c, where the guest creates files.
    emu = ttd.create_emulator("c:/sample.exe", emulation_root="root")
    replay = ttd.Replay(trace, emu)
    replay.seek(store.position - 1)                 # also seeks backwards
    rip = emu.read_register(sogen.Register.rip)
    # Forward from where the replay stopped, without restoring a checkpoint (a single step takes ~0.03 ms instead of
    # a seek's). Refuses to move back or to go on after the emulator ran; seek after changing it.
    replay.run_to(replay.position + 1)

    # Keyframes: replayed states kept in memory (pages shared between them, ~0.15 MiB each), which later seeks restore
    # instead of decoding a checkpoint and replaying from it. A seek keeps one at the last multiple of 25,000 before
    # its target, so moving back from there is cheap. prepare_seeks replays the whole trace on extra emulators in
    # parallel and keeps one at every multiple; afterwards a seek anywhere takes about 30 ms. Keyframes belong to the
    # Trace object (all its replays share them) and the least recently used are dropped beyond keyframe_budget (1 GiB;
    # 0 turns them off).
    trace.prepare_seeks([ttd.create_emulator("c:/sample.exe", emulation_root="root") for _ in range(8)])
    print(trace.keyframe_count, trace.keyframe_memory >> 20, "MiB")

    # Replay scans: each replays the whole trace with verification and leaves the emulator at its end.
    strings = replay.strings(minimum_length=6)       # RecoveredString: address, position, encoding, value
    buffers = replay.buffers()                       # RecoveredBuffer: address, size, positions, writer_ip, data
    waves = replay.self_modifying_waves()            # first write-then-execute hit of each wave

    # Fork: after a seek the emulator is an ordinary emulator. Change it and run on unverified;
    # a later seek returns to the recorded timeline.
    emu.write_memory(0x140005000, (0x4141).to_bytes(8, "little"))
    emu.start(10_000)
    replay.seek(store.position)

    # Recording a fork: a trace recorded after a seek starts at that position (trace.start_position) and
    # replays on its own like any other trace. max_instructions counts from the fork.
    replay.seek(store.position)
    emu.write_memory(0x140005000, (0x4141).to_bytes(8, "little"))
    fork = ttd.record(emu, "fork.sogttd", max_instructions=100_000, manifest={"parent": "sample.sogttd"})

    # Where two traces part: the first event recorded differently (kinds both recorded, data included), from the
    # later start to the earlier end, or None. For the fork above, the first access that sees the changed memory.
    difference = ttd.first_difference(trace, fork)
    print(difference.first, difference.second)       # Events; None where a trace has no further event
```

`Replay` refuses emulators that are not deterministic (more than one vCPU, no instruction precision, no
relative clock, or a live UI whose events cannot be recorded; `sogen.windows.create_application(..., headless=True)`
gives a headless one). `Trace.ui_inputs` lists the window events a recording logged;
`ttd.inject_ui_event(emu, window, message, wparam, lparam)` delivers one as if the host window produced it, once that
window exists (scripted input; a recording logs it like live input). Events injected after a seek and before
`ttd.record` reach the fork at its first pump: they are logged at the fork's start position, after its initial
checkpoint, and replays deliver them from there. An emulator made with `sogen.windows.create_application` instead of `ttd.create_emulator`
also lacks the CPUID overrides and would diverge at the first CPUID. `test/ttd_python_test.py` covers queries,
the manifest, replay of a CLI trace, a fork and a recorded fork (replayed in Python and the CLI), divergence and
CPUID-mismatch errors, the replay scans (also on a fork), the syscall, module, and thread lists, a replay after an
input file the recording saw was deleted, a replay in an empty root, and replay of a Python trace in the CLI. The replay
scans start from the trace's initial checkpoint, so they also work on a recorded fork. Every replay scan
verifies all recorded events, takes recorded inputs unless strict, and delivers recorded window input.

## Native library

`src/windows-ttd` builds three static libraries, so a tool that only reads traces does not link the emulator:

| Target | Headers | Needs | Provides |
| --- | --- | --- | --- |
| `windows-ttd-reader` | `ttd_trace.hpp`, `ttd_format.hpp`, `ttd_chunk.hpp` | `emulator-common` (zstd) | `ttd::trace` and every query that does not replay: accesses, `memory_at`, calls, `calls_to`, `indirect_branches`, `exceptions`, modules, threads, syscalls, ids |
| `ttd-recorder` | `native_ttd_recorder.hpp` | the reader, `emulator`, `disassembler` | backend-neutral architectural recording plus optional module, thread, syscall, and memory-map observations |
| `windows-ttd-view` | `ttd_view.hpp`, `ttd_playback.hpp` | the reader, `emulator`, `unicorn-emulator` | `ttd::cpu_view` (`Trace.cpu_at`): registers at a position on a standalone Unicorn CPU; `ttd::cpu_views_at` (`Trace.cpu_at_many`) for many positions, one replay per snapshot interval; `ttd::playback` plays a recording back from the trace alone |
| `windows-ttd` | `ttd_record.hpp`, `ttd_session.hpp`, scans | both, `windows-emulator` | recording, replay (`seek`, `run_to`, `replay_to_end`), keyframes, replay scans |

`ttd::keyframes(trace)` and `ttd::share_keyframes(reader, other)` are free functions of `windows-ttd`
(`ttd_keyframes.hpp`, included by `ttd_session.hpp`), so a reader-only build that calls them fails to compile; the
reader only holds the store's pointer (`trace::keyframes_slot`). A `trace` is not thread-safe (one file stream,
caches, the view's CPU): open one per thread or cursor, which reads only the tables (about 25 ms for a 189 MB trace).
`src/windows-ttd/inspect` (`ttd-inspect TRACE [manifest | modules | syscalls | threads | events FIRST [COUNT] |
memory POSITION ADDRESS SIZE | exceptions | calls-to ADDRESS | branches ADDRESS SIZE [jumps]]`) is a reader-only consumer.
The long operations take a `ttd::operation_control`: `interrupted()` returning true
makes them throw `ttd::operation_cancelled`, and `progress(done, total)` reports work done; both run on the
calling thread (`prepare_keyframes` polls them while its workers run, so they need not be thread-safe). In Python,
`Trace.prepare_seeks(emulators, interrupted=..., progress=...)` raises `ttd.OperationCancelled`.
`test/ttd_reader_test.py ANALYZER SAMPLE` covers the reader queries against `cpu_at` and cancellation (SAMPLE
should raise hardware exceptions, like `test-sample`).

## Recording and querying

Use an ordinary Sogen Windows emulation root and a Windows PE:

```sh
analyzer --ttd-record sample.sogttd --ttd-checkpoint-interval 500000 -e root c:/sample.exe
analyzer --ttd-record writes-only.sogttd --ttd-no-read-trace --ttd-no-execute-trace -e root c:/sample.exe
analyzer --ttd-replay writes-only.sogttd --ttd-scan-selfmod -e root c:/sample.exe
analyzer --ttd-query sample.sogttd --ttd-address 0x401000 --ttd-size 0x100
analyzer --ttd-query sample.sogttd --ttd-access read --ttd-address 0x401000 --ttd-size 0x100
analyzer --ttd-query sample.sogttd --ttd-access execute --ttd-address 0x401000 --ttd-size 0x100
analyzer --ttd-query sample.sogttd --ttd-address 0x401000 --ttd-size 0x100 --ttd-from 1000 --ttd-to 2000
analyzer --ttd-query sample.sogttd --ttd-access all --ttd-address 0x401000 --ttd-from 1000 --ttd-next-access
analyzer --ttd-replay sample.sogttd --ttd-seek 1000 --ttd-read 0x401000
analyzer --ttd-selfmod sample.sogttd
analyzer --ttd-record packed.sogttd --ttd-max-instructions 12000000 --ttd-no-read-trace -e root c:/sample.exe
analyzer --ttd-first-selfmod packed.sogttd
analyzer --ttd-first-selfmod packed.sogttd --ttd-address 0x140001000 --ttd-size 0x11000
analyzer --ttd-replay packed.sogttd --ttd-seek 9343590 --ttd-dump-image unpacked.mem
analyzer --ttd-replay dll.sogttd --ttd-seek 8493589 --ttd-dump-image unpacked-dll.mem --ttd-dump-address 0x104a70000 --ttd-dump-size 0x4c000
analyzer --ttd-replay sample.sogttd --ttd-strings strings.tsv
python3 tools/ttd_taint.py sample.sogttd --taint input:0x140002000:35 --register rax
```

Linux and macOS analyzers can record the same indexed access container:

```sh
EMULATOR_LINUX=1 analyzer --root linux-root --ttd-record linux.sogttd \
  --ttd-checkpoint-interval 500000 ./sample
EMULATOR_MACOS=1 EMULATOR_UNICORN_TCG_BUFFER_MB=256 analyzer --root macos-root \
  --writable-path /tmp ./macos-run-tmp --ttd-record macos.sogttd \
  --ttd-checkpoint-interval 500000 ./sample
EMULATOR_LINUX=1 analyzer --root linux-root --ttd-replay linux.sogttd ./sample
EMULATOR_MACOS=1 EMULATOR_UNICORN_TCG_BUFFER_MB=256 analyzer --root macos-root \
  --writable-path /tmp ./macos-run-tmp --ttd-replay macos.sogttd ./sample
ttd-inspect linux.sogttd
ttd-inspect linux.sogttd manifest
ttd-inspect linux.sogttd modules
ttd-inspect linux.sogttd syscalls
ttd-inspect linux.sogttd threads
ttd-inspect linux.sogttd events 0 10
ttd-inspect linux.sogttd memory 1000 0x401000 32

```

These POSIX traces record exact execute/read/write/host-write events, register snapshots, memory-map changes, and the
semantic observations supplied by each emulator. Checkpoints contain complete CPU, emulator-control, and mapped-memory
state. An ordered native-input transcript records every syscall boundary, hardware timestamp input, and macOS lazy
shared-cache fault, including ordered guest-memory/mapping effects and the resulting control state. `--ttd-replay`
restores the first checkpoint, executes guest instructions between those
boundaries without repeating host I/O, applies the recorded effects, and compares complete state at every checkpoint.
The manifest advertises `replay=deterministic-v1`, `nondeterministic_inputs=native-inputs-v1`, and a platform-specific
`checkpoint_state`. The shared indexed reader remains platform-neutral; Linux and macOS analyzers alone interpret
their opaque platform state.

macOS `fork` and `posix_spawn` descendants are recorded as process-scoped sidecars beside the requested trace:
`NAME.pid-PID.sogttd`. Every sidecar identifies its process and parent in its manifest; `process_trace_naming` and
`trace_group` make the set discoverable without merging distinct address spaces. `--writable-path GUEST HOST` maps only
explicit scratch paths writable and leaves the shared root read-only. Process trees can hold several Unicorn backends
while parents are suspended; `EMULATOR_UNICORN_TCG_BUFFER_MB` configures each backend's translation cache when the
2-GiB single-process default would exceed the host address-space limit.

The macOS emulator schedules libdispatch workqueue and workloop requests on one deterministic secondary-thread
executor. It uses the registered `start_wqthread` entry point, Darwin's pthread stack/TSD layout, `kevent_qos_s`
delivery, workloop IDs, per-thread Mach ports and `WQOPS_THREAD_*_RETURN` parking contract. Immediately runnable threads
created through `bsdthread_create` use the same executor and return through `bsdthread_terminate`; this covers
asynchronous resolver work without running guest threads concurrently. The executor intentionally serializes workers:
traces retain real userspace worker execution and thread identities without introducing host scheduling nondeterminism.
This is not a model of simultaneous CPU execution.

Linux and macOS native networking accepts explicit `offline`, `egress`, and `live` policy. TCP and UDP support IPv4 and
IPv6, semantic DNS/mDNS intent, poll plus epoll/kqueue readiness, common socket options, socket pairs, and live-mode
bind/listen/accept. Raw sockets fail closed. Network answers and complete syscall effects are replay inputs, while
`native-network-v1` semantic events are embedded for indexed offline queries. Unix-domain socket pairs are modeled;
named Unix-domain services remain unavailable rather than reaching arbitrary host services. Linux and macOS forked
processes receive separate deterministic trace sidecars.

The trace manifest records only Sogen's generic `network=offline|egress|live` execution policy. Deployment-specific
routing labels such as NAT or Tor belong to the orchestrator and are neither accepted by the analyzer nor encoded in
the trace. A host DNS relay is supplied explicitly through the generic `--dns-proxy IP:PORT` option; Sogen does not
read orchestrator-specific environment variables.

The application and root for replay must match the recording. `--ttd-seek N`
restores the nearest checkpoint at or before `N` and executes the remaining
instructions. While it does, every access of a recorded kind is compared with
the trace (kind, step, instruction pointer, address, size, instruction bytes
for executes, and the bytes read or written for v7 and v8 traces); a mismatch, or a
recorded event at or before `N` that never occurs, fails the seek with the
first differing event. Running
the same command with `N-1` implements reverse instruction step. The CLI
prints the resulting instruction pointer. Positions are represented as
`N:0`, corresponding to Binary Ninja's `(sequence, step)` pair.
`--ttd-read` prints an eight-byte guest memory value at that position.

Recording and replay force Unicorn, one vCPU, instruction precision,
`--reproducible` (Sogen's relative-time clock, and CPUID no longer advertises
RDRAND, which Unicorn serves from the host's random source outside MSVC
builds), and a recordable UI. Host window events (focus, mouse, keys) arrive
whenever the desktop delivers them, so they are input: `ttd::recordable_ui_backend`
wraps the real window while recording and logs every event it delivers with the
number of trace events recorded before it and the latest checkpoint index (the
`ui_inputs` section). A replay runs headless and delivers the logged events at
the same points instead of live input; after a Python seek the emulator takes
live input again, so a fork is interactive. The analyzer records with its
normal window and replays headless; `ttd.create_emulator` shows the window
unless `headless=True`. `ttd::require_deterministic` refuses a plain live UI
backend.

Syscalls and host writes (statuses, network data, file contents) are the
environment's input to the guest. The trace stores every host write's bytes
and, for every dispatched syscall, the events its handler produced and the
value it left in RAX (the `syscalls` section). A replay checks each syscall as
one unit when its handler returns. If its live events or result differ from the
recording (a file that no longer exists; a live DNS answer or a host-assigned
UDP port in traces without network inputs), the replay undoes the handler's live host writes (newest first,
restoring the bytes each replaced), applies the recorded ones, and sets RAX to
the recorded result, so the guest continues with what it saw while recording.
A host write outside a syscall (exception dispatch, window messages) that
matches its recorded event in position, address, and size but carries
different data takes the recorded bytes. Both count as inputs taken from the
recording (`inputs taken from the recording` in the CLI,
`SeekResult.substituted_inputs` in Python). `--ttd-strict` /
`Replay(..., strict=True)` reports them as divergences instead, naming the
syscall, which is how value verification found emulator writes of
uninitialized host bytes. Emulator state outside guest memory and registers
keeps the live outcome (a handle the live call did not open, a socket's
state), so a live input that changes later scheduling, memory mappings, or
emulator objects the guest uses again can still diverge. Traces recorded before
the `syscalls` section existed replay with per-write substitution only.

`--ttd-no-checkpoints` keeps just the initial snapshot for comparison. The
default interval is 500,000 instructions. Checkpoints are taken only between
instruction-budgeted `start()` calls, when emulator state is quiescent.
`--ttd-max-instructions` bounds recording and finalizes the trace at the limit.
A guest failure before the limit can also leave a finalized trace.

Recording runs the guest several times slower than a plain run, which a peer
can notice. A WinINet HTTPS request verifies the server's certificate between
the TLS handshake and the request; under recording that took 23 s against
`example.com` (15 s without the root list update), and its server closed the
idle connection after 13 to 17 s (`ERROR_HTTP_INVALID_SERVER_RESPONSE`, 12152).
About half of the guest's certificate work is crypt32's automatic root list
update, which decodes and verifies the cached `authroot.stl`.
`create-root.bat no-root-auto-update` turns it off in a new root (policy
`DisableRootAutoUpdate`), and `--reg-file` with this file does the same for an
existing one:

```
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\SystemCertificates\AuthRoot]
"DisableRootAutoUpdate"=dword:00000001
```

Both change the guest's environment, so they are not the default. Plain
analyzer runs skip most of that work: outside observe-only mode, which TTD
uses, the analyzer stubs `WinVerifyTrust`.

`--ttd-replay T --ttd-verify-checkpoints` checks replay determinism, including
written values: for every checkpoint it restores the previous checkpoint (or
the initial snapshot), replays the interval with event verification, and
compares the complete serialized emulator state with the recorded checkpoint,
printing `matches`, the first differing state offset, or the event at which
the interval's replay diverged, and continues with the next interval. All
checkpoints of `ttd-step-sample` match. A complete recording of `test-sample`
with its live window (30.18M instructions, 60 checkpoints, 4 window events
recorded) matches in all 60 intervals, taking up to 3 inputs from the
recording: two DNS answers delivered over ALPC (`NtAlpcSendWaitReceivePort`),
which differ only when the live answer changes, and a UDP datagram's sender
address, whose port the host OS assigns afresh each run
(`NtDeviceIoControlFile`, `afd_endpoint::ioctl_receive_datagram`). With
`--ttd-strict` exactly those intervals fail. Before window events were recorded and host writes
substituted, 56 to 58 intervals matched: besides the live network input, a
focus event arriving at a different moment in the replay rewrote the shared
`USER_SERVERINFO`. Value
verification also exposed emulator writes that copied uninitialized host
stack bytes (struct padding) into the guest, for `TokenBnoIsolation` and for
window-message callback arguments; those are fixed.

`--ttd-playback T` plays a recording back from the file alone: it needs no
program, emulation root or registry, and builds no emulated process. The
recorded instructions run on a standalone CPU. What the host did between them
comes from the trace: the register snapshots, host writes, mappings and section
views. No system call handler runs, so files that were added to or removed from
a root cannot change the result. Every access is checked against its event, and
registers and committed memory are compared with every checkpoint (`matches` or
`differs`). Reads of `KUSER_SHARED_DATA`, whose clock changes without events,
get their recorded bytes. Another process can change section memory, which the
trace has no events for: such bytes are taken from the recorded reads and the
checkpoints, and counted in the last line. Full recordings made before they
stored where a checkpoint has section memory (section type 33) only have the
reads.
Traces without register snapshots or section views are refused, as are light
recordings without a clock (see "Light recordings").

`--ttd-replay` plays such a recording back the same way for `--ttd-seek`,
`--ttd-read`, `--ttd-dump-image` and the scans (`--ttd-strings`,
`--ttd-buffers`, `--ttd-scan-selfmod`), so they need only the trace; an
application or `-e` on the command line is ignored. The clock in
`KUSER_SHARED_DATA` can be out of date at a position reached this way in a
full recording. An
emulator that runs the system call handlers again replays every other
recording, and every recording with `--ttd-strict` or
`--ttd-verify-checkpoints`. In Python, `Replay(trace)` plays back and
`Replay(trace, emulator)` uses an emulator.

`--ttd-access` accepts `read`, `write` (the default), `host-write`, `execute`,
or `all`. The directional query flags also use that access filter.

Host writes are guest-memory writes made by Sogen itself rather than by a guest
instruction: syscall output buffers, loader and section mappings, exception and
APC frames. They are recorded whenever write tracing is on, with the step and
RIP at the time of the write (for a syscall, the instruction after `syscall`),
and `write` queries list them with `kind=host-write`, including the written
bytes. Writes through host-mapped guest memory and MMIO
regions are not reported. The self-modifying-code analyses consider guest
writes only, so code mapped by the loader is not reported as written code.

## Post-recording analyses

`--ttd-selfmod` streams the access events in order and reports an instruction
range when any of its bytes were written earlier in the same trace. Hits are
grouped by executed address, with the first matching writer and execution
positions plus an execution count. This is a write-before-execute finding;
loader relocations or legitimate generated code can also produce hits. It does
not determine whether the bytes differ from the original image.

`--ttd-first-selfmod` selects the earliest hit by execution step across the
entire recorded address space by default, including allocated regions outside
the original image. `--ttd-address` and `--ttd-size` optionally restrict the
reported instruction start address. The earliest hit can still be a packer
stub or legitimate generated code rather than an unpacked payload entry.
Replay to one step before the selected execution and use `--ttd-dump-image`
with `--ttd-dump-address` and `--ttd-dump-size` to capture the relevant guest
region. The output is raw mapped memory, with unmapped pages zero-filled; it
is not a reconstructed on-disk PE with repaired imports or sections.

For a trace with write events, `--ttd-scan-selfmod` restores the initial snapshot,
replays the whole trace, verifies every recorded event as a seek does (taking
recorded inputs unless `--ttd-strict`, and delivering recorded window input), and also
compares each observed write with its recorded position, instruction
pointer, address, and size, and checks the byte range of each executed
instruction against earlier writes. It prints the first overlap only after
the complete replay verifies. A replay divergence is an error, not evidence
that no written code executed. Execute-address queries and instruction-byte
analysis still require execute recording; this scan does not build a
persistent execute index.

Add `--ttd-dump-image first-hit.mem` to capture the original image at the
first write-before-execute hit. `--ttd-dump-address` and `--ttd-dump-size`
select a different range, such as an allocated code region. This capture is
taken before the matched instruction executes and saved only after the full
replay verifies. The scan capture limit is 64 MiB.

The scan needs neither the recorded application nor its DLLs, but file
syscalls still run against the emulation root. Guest file creation can change
a branch: replaying a trace recorded with a writable root against a read-only
root diverged at `NtCreateFile` in one packed sample. Give a trace recorded
with a writable root a writable one, with the folders the guest used.

`--ttd-strings` restores the initial snapshot and deterministically replays
the application up to the recorded instruction count, verifying every recorded
event as a seek does. It scans committed memory at the initial position and scans
around each guest write after its instruction completes. It emits a TSV with
address, observed instruction position, encoding, and value. The
heuristics currently recognize NUL-terminated printable ASCII and ASCII-range
UTF-16LE strings of 6 to 4096 characters. `--ttd-min-string-length` changes
the lower bound. Growing prefixes at one address are coalesced into the
longest observed value; distinct replacements at that address are retained.
Like `--ttd-scan-selfmod`, the scan needs neither the application nor its DLLs.
It costs a full replay and cannot recover bytes that were never present at an
instruction boundary, writes made outside the hooked guest CPU, nonprintable
encodings, or strings outside the heuristic length and termination rules.

`--ttd-buffers OUT.tsv` replays a trace with write events from its
initial snapshot, verifying every event as `--ttd-scan-selfmod` does, and groups
guest writes into regions: writes within 16 bytes and 250,000 instructions of
a region extend it, and overwrites update it in place. A region is classified
when a write changes bytes that were executed, when it would exceed its size
limit, when its memory is remapped, when it is evicted, or when the replay
ends, so it reports its last contents: data wiped in place (for example a
decrypted buffer zeroed after use) is not recovered here, while `--ttd-strings`
does see transient text. Each contiguous run of at least 16 written bytes is
reported with the first kind that applies: a file signature
(`pe_image`, `elf_image`, `png_image`, `jpeg_image`, `gif_image`, `bmp_image`,
`pdf_document`, `zip_archive`, `gzip_stream`, `sqlite_database`,
`pem_private_key`, `pem_public_key`), `contains_executed_code`, `ascii_text`
(at least 32 bytes, 90% printable), `utf16le_text`, `high_entropy_buffer`
(at least 256 bytes and 7.5 bits per byte), or `buffer` (at least 512 bytes).
Printable runs inside a region are also reported as `ascii_string` (16+
characters) and `utf16le_string` (12+ characters), and signatures found inside
a region as their own rows. The TSV has `address, size, first_step, last_step,
writer_ip, writes, kind, preview, artifact`; region bytes are saved under
`OUT.tsv.buffers/`. Limits: 256 KiB per region, 16,384 active regions, 20,000
results, and 64 MiB of retained bytes (`skipped` in the summary line counts
bytes that could not be read back).

`test/ttd_dynamic_sample.c` constructs `SOGEN_TRANSIENT_BUFFER` in ASCII and
UTF-16LE and then erases both buffers. It also writes a six-byte function into
allocated executable memory, calls it, patches it, and calls it again. The
sample exited successfully; string recovery found both transient buffers,
and the self-modifying-code scan reported two executed instruction ranges.
The same scan returned no hits for `test/ttd_large_sample.c`. On the local
Apple Silicon test, string recovery took 4.88 seconds and the self-modifying
scan took 0.46 seconds for the dynamic sample. String recovery on the larger
200,000-iteration sample took 7.58 seconds, including a full deterministic
replay and initial memory scan.

`tools/ttd_taint.py` is an experimental post-recording taint pass (requires
Python Capstone 5). `--taint NAME:ADDRESS:SIZE[:STEP]` labels bytes at the
initial position or just before the specified instruction position; the
option can be repeated for independent taints. The pass walks
the event stream, disassembles the recorded bytes of each executed x64
instruction, and derives the last read and write position for each supported
general-purpose or XMM register. It propagates byte taints through MOV,
MOVZX/MOVSX, LEA, basic arithmetic/bitwise operations, PUSH/POP, and MOVS.
It prints tainted memory writes, a bounded count of unsupported tainted
flows, and an optional register's last read/write. `--through-step` limits
analysis to a position. Read, write, and execute recording must all be on.
Host writes in a v7 or v8 trace clear taint from the bytes they overwrite; they are
not yet taint sources. With a threads section, register taint and the
last read/write positions are kept per thread (memory taint is shared);
`--thread ID` picks the thread `--register` reports on (default: the one
that ran last).
For `test/ttd_xor_string_sample.c`, tainting the 35 encoded bytes at
`0x140002000` produced 34 tainted output-byte writes beginning at
`0x140005000`, with zero reported unsupported tainted flows through position
`0x219680`. The pass took 26.30 seconds on the local Apple Silicon Mac over
about 2.2 million instructions. Its v4 trace was 234 MiB (241 MiB allocated).
This is a prototype: flags, implicit dependencies, other instruction families,
thread-specific register state, MMIO, and data from the initial snapshot other
than selected source ranges are not fully modeled. A gap means the reported
taint flow may be incomplete.

## Light recordings

`--ttd-light` or `ttd.record(..., light=True)` leaves out the reads, writes and executions of the guest. What stays is
what a replay needs, such as checkpoints, host writes and syscalls, along with modules, threads and the memory map.
Recording takes about 1.5 to 3 times as long as a plain run. Checkpoints are 5,000,000 instructions apart by default.

Like a full recording, the file alone is enough for a seek, `--ttd-strings`, `--ttd-playback` and `ttd.Replay(trace)`.
Between what the host did, the guest runs on without its accesses being checked: a difference shows at the next system
call, whose arguments are, or at a checkpoint with `--ttd-playback`. Light recordings made before they had a clock section
still need the emulator that runs the system call handlers again.

Replays and seeks work as with a full recording. Event numbers count host writes only, so use positions to refer to a
moment. `Trace.written_pages(interval)` lists the pages that guest instructions wrote to between two checkpoints.

Queries take the missing accesses from an index file beside the trace (`sample.sogttd.idx`), which replays fill with
everything between two checkpoints at a time. This needs the program and the emulation root of the recording:

```python
trace = ttd.Trace("sample.sogttd")
emulators = [ttd.create_emulator("c:/sample.exe", emulation_root="root") for _ in range(2)]  # one thread each

# From now on, queries index what they need: the last write to an address only what wrote to its page, for example.
trace.attach_indexer(emulators)
trace.previous_access(0x140005000, 8, position=trace.instruction_count, kinds=ttd.WRITE)

ttd.build_index(trace, emulators, start=0, end=None, progress=lambda done, total: print(done, total))  # all of it
print(trace.indexed_ranges)
for event in trace.events(start=1000, end=2000):
    print(event.position, event.kind)
```

```
analyzer --ttd-index sample.sogttd -e root c:/sample.exe
analyzer --ttd-index sample.sogttd --ttd-from 1000000 --ttd-to 2000000 -e root c:/sample.exe
```

Without an indexer, a query that needs positions the index lacks raises `ttd.NotIndexedError` with these positions, never
a partial answer. A replayed interval is added only if it ends with the registers and memory of the recorded checkpoint.
The index stays valid for later sessions and for the command line queries; deleting it only costs the time to build it
again. Only one process can add to it at a time, while others read it.

Light recordings have format version 11, which older builds refuse: version 10 with host writes as the only events, a
checkpoint at the end, and two more sections, each a zstd frame of varints:

- Written pages (type 32): the interval count, then per interval the page count and the page number deltas.
- Clock (type 35; absent in older traces), which the guest's reads of `KUSER_SHARED_DATA` follow from: the ticks per
  second, the zigzag encoded system time at tick 0 in nanoseconds since 1970, and the count of idle times, then per idle
  time the step delta and the zigzag encoded delta of its ticks. The virtual time at an instruction is its step plus the
  ticks of the last idle time at a smaller step. After the varints follow the bytes of `KUSER_SHARED_DATA`, whose
  `SystemTime`, `InterruptTime` and `TickCount` a replay computes.

Their register snapshots (type 13) are taken only where something other than a guest instruction changed the registers.

Like full recordings, they also have the checkpoint section memory (type 33), a zstd frame of varints: the checkpoint
count, then per checkpoint the size of the section view state its decoded state ends with. `memory_at` reads shared memory
from it. Full recordings made before they had this section show only the shared memory an access shows.

The index file starts with 8 bytes magic (`SOGTTDI1`) and the trace's `trace_id`, padded with zeros to 40 bytes. An index
with another ID is ignored, and replaced when something is added. Then follow records in any order, each with a header of
three `u64` (the interval, the size of the segment after it, and the XXH64 of both and the record's file offset). The
header is written last, so the records end at the first invalid one.

A segment is laid out like a version 10 trace of one interval, with offsets from its own start and event numbers from the
start of the interval. It has the sections for the chunk table, page index, code table, bulk table, register snapshots,
syscalls, threads, thread stacks, mapping changes, memory regions, section views, modules and one checkpoint state boundary.
Its large guest accesses are in its own bulk block, numbered from the light trace's checkpoint count; large host writes
refer to the light trace's bulk blocks.

## Format v10

All fields are little-endian; `tools/ttd_format.py` is a reference reader and
writer. The 48-byte header is `SOGTTD10` plus five `uint64_t` values:
instruction count, event count, recorded access kinds (a nonzero mask of the
kind values below), section count, and section-table offset. A section-table
offset of zero marks a recording that was never finalized. Event chunks,
checkpoints, and bulk blocks follow the header in the order the recorder
finished compressing them (not necessarily recording order); the tables at the end are
found through the section table (24-byte entries `type, offset, size`):

- Chunk table (type 1, size = entry count): 48-byte entries `first_event,
  event_count, first_step, last_step, offset, size`, contiguous in event
  number.
- Checkpoint table (type 2, size = entry count): 32-byte entries `step,
  offset, size, base`. Entry 0 is the initial state, the serialized emulator
  state compressed with zstd, at step 0 or, for a trace recorded from a
  forked replay, at the fork position (no event has a smaller step). Every other checkpoint is a zstd delta
  (`refPrefix` with long-distance matching) against the state of checkpoint
  `base`. The recorder uses `base = i - p`, where `p` is the largest power of
  16 dividing `i`, so restoring any checkpoint decompresses fewer than 16
  deltas per power of 16 (17 states for checkpoint 47: 47 to 32, 16, and 0).
  When `i - base` is at most 16, the delta's reference is the base state
  followed by bulk blocks `base` to `i - 1`, so memory filled by large host
  writes (mapped images, file reads) is not stored again in the checkpoint.
  A checkpoint the page checkpoints section lists is instead a page
  checkpoint, with the same bases: the size of its objects frame as a
  `uint64_t`, the objects frame (the state serialized without memory
  contents, `serialize_without_memory_contents`, as a zstd delta against the
  base's state without its memory contents), then a zstd frame of the page
  count, varint page-number deltas, and 4 KiB of contents per page. That frame
  is a delta against bulk blocks `base` to `i - 1` under the same condition,
  unless they are empty. The pages are every committed page a write, a host
  write, or a mapping change touched since the base; every other committed
  page holds the base's bytes (zeros where the base had none). The reader
  rebuilds the full state, byte for byte what `create_emulator_state` gives,
  so restores and `memory_at` see no difference. Recordings use page
  checkpoints whenever they record writes and host writes: compressing a full
  state at every checkpoint slowed recording by about 30%, even on other
  threads.
- Page index (type 3, size = block count): 32-byte block entries
  `first_page, entry_count, offset, size`. Each block is a zstd frame of up to
  4,096 consecutive page entries `(page, chunk, kinds)`, sorted by page and
  chunk, one per 4 KiB page touched by any event of a chunk with the union of
  the kinds that touched it. The frame holds three `uint64_t` stream sizes and
  then the streams: varint page deltas (the first relative to `first_page`),
  varint chunks (deltas while the page repeats), and one kinds byte per entry.
  A query decodes only the blocks covering its pages and then only the chunks
  they list.
- Code table (type 4, size = compressed bytes): one zstd frame of 32-byte
  entries `address, size, bytes[16]`, one per distinct executed instruction
  (address and bytes), in order of first execution. Self-modified code gets a
  new entry for each new byte sequence at an address.
- Bulk table (type 5, size = entry count, one per checkpoint): 16-byte entries
  `offset, size`. Block `i` is one zstd frame (absent when `size` is zero)
  holding, in recording order, the bytes of every access larger than 16 bytes
  recorded after checkpoint `i` and before checkpoint `i + 1` (or the end).
  The recorder closes the current event chunk at every checkpoint, so a chunk
  never spans two intervals. Before compression, an x86-64 filter makes the
  32-bit displacements of `E8`/`E9` (call/jmp rel32), `FF 15`/`FF 25`
  (call/jmp `[rip+disp32]`), and `48`/`4C` followed by `89`/`8B`/`8D` with a
  RIP-relative ModRM (`modrm & 0xC7 == 0x05`) absolute: scanning from offset
  0 while 8 bytes remain, a candidate whose displacement field at offset `f`
  has a top byte of `00` or `FF` gets `(disp + f) mod 2^25`, sign-extended
  from bit 24, and the scan continues at `f + 4`; any other candidate
  continues at `f + 3`, and a non-candidate at the next byte. The decoder runs
  the same scan with `disp - f`. Calls to the same target then repeat
  byte-for-byte, which saves 9% of bulk bytes on `test-sample`.
- Manifest (type 6, size = bytes, at most 1 MiB; absent in older traces):
  key/value pairs, each a `uint32_t` key length, a `uint32_t` value length,
  and the UTF-8 key and value bytes. The recorder writes `build` (`git
  describe` of the Sogen tree, `-dirty` with local changes), `backend`,
  `cpuid` (the version of the CPUID results the recording depends on), `ui`
  (`recorded` or `headless`; absent in older traces),
  `emulation_root` (empty in host mode), `registry` and `system_dlls`
  (XXH64, as 16 hex digits, over each file's name, 64-bit size, and full
  contents, in order: hives `SYSTEM`, `SECURITY`, `SAM`, `SOFTWARE`,
  `HARDWARE`, `NTUSER.DAT`; `ntdll`/`kernel32`/`kernelbase.dll` from
  `System32`; a missing file contributes its name and `missing`),
  `windows_version`, `executable`, `command_line`, and
  `checkpoint_interval`, then the front end's entries (`tool` is `analyzer`
  or `sogen.ttd`; Python adds the `manifest=` entries of `ttd.record`). A
  seek refuses a trace with another `backend` or `cpuid`. The emulation root,
  hives, system DLLs, and build live outside the checkpoints and are read
  again by a replay, so a divergence message lists those that differ
  (`Replay.manifest_differences()` in Python). `environment_differences`
  (`ttd.environment_differences(trace, **settings)`) checks the same before
  an emulator exists, and `registry_fingerprint` / `system_dll_fingerprint`
  (also in `sogen.ttd`) compute the two values for a folder. For traces with
  the registry hives section, the hive files do not matter (`registry` never
  differs). `SECURITY` and
  `SAM` are optional: the emulator does not read them, and a registry
  without them (no password hashes or LSA secrets) records and replays.

- UI inputs (type 7, size = entry count; absent in older traces): 56-byte
  entries `checkpoint, event_number, step, window, message (uint32), reserved
  (uint32), wparam, lparam`, one per host window event delivered while
  recording, in delivery order: it reached the guest after `event_number`
  events were recorded, after checkpoint `checkpoint` was taken. A replay
  from checkpoint K delivers the entries with `checkpoint >= K` at the first
  UI pump where it has verified `event_number` events. Replays therefore stop
  at every checkpoint between the start and the target, as the recording's
  budgeted `start()` calls did, since the UI is pumped at those boundaries.
- Syscalls (type 8, size = compressed bytes; absent in older traces): one
  zstd frame of the entry count, the name count, six `uint64_t` stream sizes,
  and six streams, one entry per dispatched syscall in order: varint step
  deltas (the position of the `syscall` instruction), varint event gaps
  (`event_number` minus the previous entry's `event_number + event_count`),
  varint ids, varint event counts, and `uint64_t` results (RAX after the
  handler); then the names, each a varint id, a varint length, and the bytes,
  as the recording emulator's `ntdll`/`win32u` export them. The handler ran
  after `event_number` events had been recorded and produced the next
  `event_count` events: its host writes, and the descriptor-table reads Unicorn
  reports when a handler loads segment registers (`NtCallbackReturn`). A
  `test-sample` recording holds 4,601 syscalls in 16 KB.
- Modules (type 9, size = compressed bytes; absent in older traces): one
  zstd frame of a varint count and, per module in load order (those mapped
  before the trace's start first, loaded at its start position), varints
  `base, size, load_step, load_event_number, unload_step + 1` (0 while still
  mapped at the end) and `unload_event_number`, then the name and the guest
  path, each a varint length and UTF-8 bytes. The event numbers count the
  events recorded before the load or unload. `test-sample`: 50 modules, 2 of
  them unloaded, 1.3 KB.
- Threads (type 10, size = compressed bytes; absent in older traces): one
  zstd frame of varints: the switch count; per switch the step delta, the
  event-number delta, and the thread id; then the name count and per thread
  that ran its id and its name (varint length and UTF-8, empty when unnamed).
  A switch is noted at the new thread's first execute event (any event when
  executes are not recorded); the first entry is the thread running at the
  start. `test-sample`: 16 threads, 190 switches, 627 bytes.
- Exports (type 11, size = compressed bytes; absent in older traces): the
  export directory of each module in the modules section, as the recording
  emulator parsed it at load. One zstd frame of the module count and three
  `uint64_t` stream sizes, then three streams over each module's exports in
  ordinal order: per module the export count and per export the ordinal delta
  (varints); the RVAs (`uint32_t`); and the names, each the varint length of
  the prefix shared with the previous name of the module, then the rest as a
  varint length and UTF-8 bytes (empty for an export by ordinal only, read as
  `#<ordinal>`). `test-sample`: 27,250 exports of 50 modules, 150 KB (0.4% of
  the trace; 208 KB as one varint stream in RVA order).
- Export forwarders (type 12, size = compressed bytes; absent in older
  traces): the targets of forwarded exports, whose RVA points at a forwarder
  string inside the export directory. One zstd frame of varints: the module
  count, then per module the number of forwarded exports and per forwarded
  export, in ordinal order, the ordinal delta and the target as a length and
  UTF-8 bytes. The target is `module.dll!name` or `module.dll!#<ordinal>`, the
  module lower case and an API set contract resolved to its host module with
  the recording's API set schema (left as written when the schema has no
  host). `test-sample`: 1,566 forwarders, 9 KB.
- Register snapshots (type 13, size = compressed bytes; absent in older traces
  and in traces without every access kind): the CPU registers as the backend
  saves them (Unicorn's context), one zstd frame each, every 64th one whole and
  the rest deltas against it. The recorder takes one before the first
  instruction, right after anything but a guest instruction changed registers
  or memory (a syscall, a thread switch, exception dispatch, CPUID or RDTSC, a
  host write), at least every 25,000 instructions (at a translated block's
  start), and at the end, so the instructions between two snapshots depend
  only on registers and recorded bytes. The table is a zstd frame of varints:
  count, then per snapshot the position and event-number deltas, the offset
  relative to the end of the previous snapshot's bytes (zigzag), the size, and
  the distance back to its base (0 for a whole one). `test-sample`: 5,768
  snapshots, 0.7 MB (1.9%).
- Mapping changes (type 14, size = compressed bytes; absent in older traces):
  every guest memory mapping and unmapping, so `memory_at` knows when earlier
  accesses stop showing a byte. A zstd frame of varints: count, then per
  change the position and event-number deltas, the address relative to the
  previous change's (zigzag), and the size. `test-sample`: 2.3 KB.
- Module machines (type 15, size = compressed bytes; absent in older traces):
  the PE machine of each module (`0x8664`, or `0x14c` for 32-bit code in a
  WoW64 process). A zstd frame of varints: the module count (that of the
  modules section), then each machine in module order.
- Thread stacks (type 16, size = compressed bytes; absent in older traces):
  per thread that ran, in the order threads first ran, its TEB and its
  `NT_TIB` StackBase and StackLimit as the TEB held them at the thread's first
  instruction in the trace (its creation, or the trace's start), plus the
  32-bit TEB and stack of a WoW64 thread (0 otherwise). Sogen commits a
  thread's whole stack when it creates it, so the bounds hold for the
  thread's life unless the guest rewrites them (fibers; `memory_at` at the
  TEB shows that). A zstd frame of varints: count, then per thread its id,
  the position and event-number deltas, TEB, stack base, stack limit, 32-bit
  TEB, 32-bit stack base, 32-bit stack limit. `trace::thread_stacks()`,
  `Trace.thread_stacks`, `ttd-inspect TRACE stacks`.
- Memory regions (type 17, size = compressed bytes; absent in older traces):
  the memory map as NtQueryVirtualMemory shows it (the memory manager's
  regions, not the backend's mappings, so guard pages and protections are the
  guest's even with DEP off). First the reserved and committed ranges when
  recording began (at the start position, event number 0), then, whenever a
  reservation, commit, decommit, release, protection or view changes, the
  ranges it touched as they became, free memory included. Each entry: position,
  event number, address, size, allocation base, AllocationProtect, `MEM_*`
  state and type, `PAGE_*` protection (`PAGE_GUARD` included), Sogen's region
  kind, and the mapped file of a file view (images are named by the modules
  section). A zstd frame of varints: the file names, then count and per
  entry the position and event-number deltas, the address relative to the
  previous entry's (zigzag), size, distance from the allocation base plus one
  (0: free), allocation protection, state, type, protection, kind, and name
  index plus one. `trace::memory_regions_at(position)` replays the entries up
  to a position into the map at that position; `Trace.memory_regions_at`,
  `ttd-inspect TRACE regions POSITION`.
- Checkpoint memory (type 18, size = compressed bytes; absent in older
  traces): per checkpoint, the offset in its decoded state at which the
  memory manager's state (`serialize_memory_state`) begins. A zstd frame of
  varints: the checkpoint count, then the offsets. With it, `memory_at` takes
  each byte from the latest write or host write since the checkpoint the
  position replays from, walking back from the position, else from that
  checkpoint's memory, so its cost follows the writes to the memory, not its
  reads and executions (all of ntdll page by page on test-sample: 0.12 s, was
  2.7 min). Bytes a mapping change covered since and nothing wrote after are
  zero while committed (per the memory regions section) and nothing
  otherwise: the emulator's own writes into new memory are recorded as host
  writes. MMIO (host-aliased memory included) is read from the accesses as
  before. The reader parses only that part of the state (reservations, then
  committed contents; MMIO contents are not in it). The first read in a
  checkpoint interval decodes that checkpoint's state; the reader keeps the
  last few decoded states (`trace::set_checkpoint_cache_size`, default 4;
  `Trace.checkpoint_cache_size`). `Trace.has_checkpoint_memory`. The memory part's
  layout is thereby read outside the emulator; `test/ttd_reader_test.py`
  compares `memory_at` with a replayed emulator's memory, so a change to it
  fails the test.
- Registry hives (type 19, size = compressed bytes; absent in older traces):
  what the recording read of each hive file, from the emulator's start, so
  that replays need no hive files. A zstd frame: the hive count as a varint,
  then per hive its file name (`SYSTEM`, ...) as a varint length and UTF-8
  bytes, the file size and the range count as varints, and per range the gap
  from the end of the previous range, the length, and the bytes. The hive
  parser reads its files only through `hive_file`, which keeps every range
  read; a replay from any checkpoint reads a subset of them, since resolving a
  key reads the same cells whether or not this run had them cached. Seeks and
  replays serve the registry from the section (`ttd::use_recorded_registry`),
  with the hive files only for data beyond it and only if their fingerprint is
  the manifest's `registry`; otherwise reading beyond it throws (the replay has
  then left the recording). An emulator for such a trace can be built with
  `load_registry = false` (Python `load_registry=False`); the analyzer loads
  no hive files to replay one. A fork stores the parts it was given and what
  it read. Size: ttd-step-sample 87 KB (1% of the trace), test-sample 208 KB
  (0.5%). SAM and SECURITY contribute only their signature and root key
  block (340 bytes each) unless the guest opens them. `Trace.has_registry_hives`.
- Network inputs (type 20, size = compressed bytes; absent in traces recorded
  before 2026-11-11): every answer the host network gave the emulator while
  recording, in the order it was asked: socket creation, polls (with how long
  a live socket was given to become ready), connects, sends and receives with
  the received bytes, addresses, the local address list, and DNS lookups. A
  zstd frame: the first input position and the input count as varints, then
  per input its call (one byte), the socket's stream, the argument (a size,
  flag or hash of what was asked), the zigzagged answer, and the data size as
  varints, followed by the data. The recorder puts a tap (`ttd_network.hpp`) in
  place of the emulator's socket factory and DNS lookup; seeks and replays
  (`ttd::use_recorded_network`) give the recorded answers instead of asking
  the host, and stop when the replay asks something else. The emulator's
  state keeps its input position, and a socket keeps its stream instead of
  its host connection, so a checkpoint or keyframe continues the streams. A
  replay therefore needs no network, and `--network` does not matter for it.
  After a seek, sockets the replay made have no host socket: a fork's guest
  sees them as reset connections and makes new ones live.
  `tools/ttd_format.py`: `Trace.network_inputs`.
- Page checkpoints (type 21, size = compressed bytes; absent before version
  10): the indices of the page checkpoints, as a zstd frame of varints: the
  count, then the index deltas. Requires the checkpoint memory section.
- Syscall registers (type 22, size = compressed bytes; absent in older
  traces): per entry of the syscalls section, in its order, the registers its
  `syscall` instruction ran with and the RAX its thread resumed with, so
  argument decoders and blocking calls need no `cpu_view`. A zstd frame of the
  entry count, seven `uint64_t` stream sizes, and seven streams: R10 (where the
  stub moved RCX), RDX, R8, R9 and RSP as `uint64_t` values; a byte per entry
  for its resume result (0 unknown, 1 the entry's result, 2 the next value of
  the last stream); and those stored resume results as `uint64_t` values. The
  resume result is RAX at the thread's next instruction: for a wait that timed
  out it is `STATUS_TIMEOUT` where the entry's result is the 0 the handler left
  at once, and it is unknown when the thread never ran again or the trace has
  no execute events. Requires the syscalls section. A `test-sample` recording
  holds the registers of 5,246 syscalls in 19 KB.
  `tools/ttd_format.py`: `Syscall.arguments`, `stack_pointer`, `resume_result`.
- Process images (type 23, size = compressed bytes): native POSIX executable transitions, as a zstd frame of
  monotonic position and event-number deltas followed by length-prefixed executable, argument, and environment bytes.
- Native replay inputs (type 24, size = compressed bytes): ordered POSIX host-input boundaries. Each entry contains
  its position, kind, call fingerprint, continuation, mapping and memory effects, and complete opaque post-input state.
  Replays consume these instead of repeating host I/O.
- Native network events (type 25, size = compressed bytes): platform-neutral socket and DNS observations, including
  process/socket identity, endpoints, hostname, byte count, error, blocked status, and captured payload.
- Checkpoint state boundaries (type 26, size = entry count): one 24-byte entry per checkpoint containing the exact
  event, mapping-change, and memory-region counts captured in that checkpoint. Older traces use position-only
  approximation when this section is absent.
- External states (type 27, size = compressed bytes): complete non-memory Windows emulator states captured after
  process-manager or debugger mutations, with monotonic position/event deltas and length-prefixed state bytes.
- External write events (type 28, size = compressed bytes): exact event numbers of host writes attributed to a
  process manager or debugger. Standalone replay substitutes only these writes when no live peer repeats them.
- Native replay delta inputs (type 29, size = encoded bytes): the type-24 fields without an outer zstd frame; each
  opaque state is itself a zstd delta against the preceding decompressed state. Readers therefore retain bounded
  compressed deltas rather than every full state.
- Windows replay inputs (type 30, size = compressed bytes): three varint tables. The first records each checkpoint's
  exact external-state and allocated-thread-ID counts. The second records mapping-change and memory-region counts for
  each external state. The third records every noninitial thread ID with its position and event number. This keeps
  managed child traces standalone-replayable and distinguishes mutations made before and after a checkpoint at the
  same instruction position.
- Section views (type 31, size = compressed bytes; absent in older traces): every view of a section whose views share
  host memory, mapped before or while recording. A write through one view changes the others without an event at their
  addresses, so `memory_at` reads a view from the reads and writes through all views of the same section memory, unmapped
  ones included. A zstd frame of varints: the count, then per view in mapping order the section memory's id, the offset in
  it, address, size, the position and event-number deltas, and the distance in positions to its unmapping plus one (0:
  never unmapped, else followed by the distance in events). In traces without it (`Trace.has_section_views`), `memory_at`
  on one view misses writes through another. Address queries (`accesses`, `next_access`, ...) always match the address
  an access used, not other views of the memory. Writes another process makes to a shared section are not recorded.
- Process inputs (type 34, size = compressed bytes; absent in traces recorded before 2027): what the process manager
  answered the emulator about other processes, such as a child's creation, exit status and memory. Waits ask for an exit
  status over and over, so it is stored only where it changed; every other call is stored at the virtual time it was made.
  A zstd frame: a flag byte (1: the recording had a process manager, 2: child processes were allowed), then varints: the
  count, and per answer the tick delta, call (one byte), process, and data size, followed by the data. Replays
  (`ttd::use_recorded_processes`) take the answers from it, so replaying a parent starts no child and does not depend on
  `--enable-children`. Events, mutants and section contents shared with another process are not recorded; a replay that
  waits for one stops with an error at the time the recording ended. A recording whose guest passes a pipe to
  a child fails at its next checkpoint.

Unknown section types are ignored, so sections can be added without a new
version. The library reads versions 1-4 and 7-10 (`ttd::is_supported_trace_version`;
5 and 6 were development formats) and refuses others; `ttd::is_trace_file` and
`ttd::trace_file_version` recognize any version from the first 8 bytes. A file of a
supported version with sections this build does not know opens without them.
Since the trace id, the manifest also holds `trace_id`, 32 random hex digits per
recording (`Trace.id`; older traces get `h` and 32 hex digits of a hash of their header and tables, 33
characters). Kind is 1 for read, 2 for write, 4 for execute, and 8 for a host
write. An event chunk is one zstd frame holding `event_count`, eight stream
sizes, and the streams. Each stream predicts from earlier events of the same
chunk only, so a chunk decodes on its own given the code table and the bulk
blocks it refers to:

- Tags, one byte per event: the kind (bits 0-3), an irregular-step flag (bit
  4), and bit 5, which for an execute means "a code id follows" and for a read
  means "the value is known".
- Steps: a varint step delta, present only for events with the irregular-step
  flag. Otherwise an execute advances the step by one and an access keeps it.
- Instruction pointers: zigzag varints, for an execute relative to the end of
  the previous executed instruction, otherwise relative to the previous event's
  instruction pointer.
- Code ids: zigzag varint deltas from one past the last code id named in the
  chunk. An execute without one reuses the id last named for its address in the
  chunk. The code table supplies its size and instruction bytes as they existed
  just before execution.
- Addresses: for an execute, the zigzag difference from its instruction
  pointer; for an access, from the address that the last access of the same
  kind by the same instruction pointer used in this chunk (or else the last
  access of the same kind).
- Sizes: varint access sizes.
- Data: the bytes of every read, write, and host write of at most 16 bytes in
  event order, except reads flagged as known, whose bytes equal what earlier
  accesses of the chunk left at those addresses and are rebuilt by the decoder.
- Bulk references: for each access larger than 16 bytes (only host writes;
  guest accesses are at most 8 bytes), a zigzag varint block delta from the
  previous reference and a zigzag varint offset relative to the end of the
  previous reference in the same block (or to 0 in another block).

Decoded accesses up to 16 bytes carry their data inline; larger ones carry
their bulk offset (payload bytes 0-7) and block (bytes 8-15).

Version 9 is identical except that it has no page checkpoints. Version 8 is
also identical except that its checkpoint states store each character of
a string as a field of its own, where version 9 stores the string as one field
(the memory part's mapped file names are read either way). Version 7 is also
identical except that bulk blocks are stored without the x86-64 filter. All
remain readable. Versions 1 to 4 stored fixed-size event records
with full checkpoint snapshots and a per-event page index; they remain readable
(1 and 2 as write-only traces, 3 without instruction bytes, 4 without access
data). Development versions 5 and 6 were never published and are rejected.

A full `test-sample` recording (30.1M instructions, 40.7M events, 61
checkpoints) is 34.0 MiB in v8 (37.5 MiB in v7); the same recording in the
v4-style layout plus access data was 4,157 MiB (2,176 MiB of fixed-size
events, 962 MiB of full checkpoints, 958 MiB of per-event index), and 169 MiB
in v6 (fixed-width columns, keyframe checkpoints, uncompressed page index). Of
the v8 trace, event chunks take 11.4 MiB (3.2 bits per instruction, including
every read and every written value up to 16 bytes; 13.2 MiB at zstd level 6),
bulk blocks 17.6 MiB
(59.8 MiB raw, almost all image contents written by `NtMapViewOfSection`;
19.4 MiB without the x86-64 filter), checkpoints 3.6 MiB (initial state
1.4 MiB, three 16-apart deltas 0.7 MiB, 57 adjacent deltas 1.6 MiB), the
code table 1.3 MiB (243,348 instructions), and the page index 0.06 MiB.
Without bulk data in the delta references the checkpoints took 46.4 MiB.
These sizes are for level 19 chunks (level 6 bulk blocks would take
22.5 MiB unfiltered). Chunks now compress at zstd level 3 and bulk blocks at
level 19, each on four background threads. Background compression still
slows the emulation thread: on a 12-core Ryzen, a beacon recording's traces
were 9% smaller with level 19 chunks, but its emulation ran about 25% slower.
Recording takes 20 s (v6: 29 s, v4-style: 61 s). Queries take
0.02 s for a next-access lookup and about 2 s for a scan of every chunk.
Address queries decode their candidate chunks on all cores, and queries for
execute events only (`Trace.calls`) skip the chunks' data: the calls of a hot
ntdll function (`RtlAllocateHeap`, 3,144 calls on a page most chunks touch)
take 0.16 s, all accesses of that page 0.31 s (1.4 s and 1.2 s on one thread).

Seeks restore the nearest earlier state and replay from it with full verification
(about 4-7M instructions/s, with the event chunks decoded ahead on other
threads). Without keyframes that state is a checkpoint. A page checkpoint is
restored by page, without building its whole state
(`trace::checkpoint_pages_for_step`): checkpoints share the pages that are the
same in them, so the reader keeps many decoded ones in the memory of
`checkpoint_cache_size` whole states, and a later restore skips the pages the
emulator is known to hold. The first restore of a checkpoint decodes up to 16
deltas per power of 16 (tens of ms), later ones take 10-20 ms, mostly Unicorn
remapping regions; the replay takes up to 0.15 s (500,000 instructions). Keyframes
(`ttd_keyframes.hpp`) are replayed states kept in memory: guest memory as 4 KiB
pages shared by content across keyframes, the rest of the state (handles,
threads, modules) as a zstd delta against an earlier keyframe's. Restoring one
writes only the pages that differ from what the emulator holds; after a seek the
emulator's state is known (keyframe plus the pages the replay wrote, checked by
a memory generation counter that any other change to the emulator advances), so
the next restore neither compares nor writes the rest. Measured on a full
`test-sample` trace (30.2M instructions, 61 checkpoints at 500,000) with 60
random positions each, same machine and load:

| | Mean | Median | p90 |
|---|---|---|---|
| Random position, before keyframes | 256 ms | 259 ms | 388 ms |
| Random position, cold (no keyframes yet) | 215 ms | 224 ms | 390 ms |
| Random position after `prepare_seeks` (8 emulators, 5.6 s, 1,257 keyframes, 184 MiB) | 36 ms | 30 ms | 62 ms |
| Checkpoint position after `prepare_seeks` | 25 ms | 23 ms | 44 ms |

After preparation a seek spends about 20 ms restoring (mostly Unicorn
remapping regions whose layout differs) and the rest replaying up to 25,000
instructions. `Replay.run_to` moves forward without restoring: about 0.03 ms per step.

Because every written and read value is recorded, a range's value history is
available offline: `--ttd-history TRACE --ttd-address A --ttd-size N`
(up to 256 bytes, optional `--ttd-from`/`--ttd-to`) lists each read and write
of the range with the bytes accessed and the range's value after the event,
shown as `??` for bytes not yet written or read since recording began.
`--ttd-query` prints the same bytes as `data=`. Seeks and every other replay
verify these bytes too, so a replay that reads or writes different values
fails at the first such access.
On the UPX-packed test PE, a v4 query at the unpacked entry
`0x140001000` returned `bytes=55` (`push rbp`) at position `0x244b89`;
the self-modifying-code pass linked it to the UPX stub write at position
`0x219cb4`.
The recorder keeps one chunk of events (65,536), the code table, the page
entries, the base state of each checkpoint level, the last 16 bulk
blocks, and up to 16 chunks and 16 bulk blocks waiting for compression in
memory, and writes chunks, bulk blocks, and checkpoints to the trace as they
are produced. Readers validate offsets, tables, and chunk contents before using
them and keep the four most recently decoded chunks and the last restored
checkpoint state cached. Queries bound candidate chunks by event number
(event numbers grow with step) and stop next/previous searches at the first
overlapping event.

### Positions and steps

An event's `step` is Sogen's instruction counter while the access happens:
the 1-based number of the instruction performing it. Its execute event and its
memory reads and writes therefore share one step, even though Unicorn reports
the execute event before the instruction runs (Sogen's counting hook is
registered before the recorder's). Position `N` is the state after instruction
`N`: a write with step `N` is visible when seeking to `N` and not at `N-1`, and
seeking to `N-1` reports RIP at the writing instruction.
`test/ttd_step_test.py` checks this on a recording of
`src/samples/ttd-step-sample`.

Positions are contiguous: every position from 1 to `instruction_count` has
exactly one execute event (for a recorded fork, from `start_position + 1`; `instruction_count`, also named
`end_position`, is the trace's last position, not its length) when execute tracing is on, which
`ttd_step_test.py` checks. The counter only counts instructions that start
executing. A thread preempted at the end of its time slice is stopped before
the instruction runs and that instruction is counted when the thread resumes,
and idle time under the relative clock advances a separate idle counter that
the clock adds in, not the instruction counter. A faulting instruction still
has its execute event and position even though it does not complete. A full
`test-sample` recording has 30,147,174 positions and as many execute events.
The header's access-event count covers all kinds, not only writes.

## Larger-program check

`test/ttd_large_sample.c` performs 200,000 loop iterations with repeated
writes to a 256-element array and writes a final 64-bit checksum. Built with
MinGW for x64 and run against the Sogen root image, it executed 3,416,772
guest instructions. The 250,000-instruction interval produced 13 checkpoints
and a 310.2 MiB v3 trace with 4,457,306 access events. A query for the checksum
address found its write at instruction `0x33efba`. Seeking there returned
`0x4f29837f20`, matching the expected arithmetic checksum and the result
from a trace recorded with `--ttd-no-checkpoints`.

On an Apple Silicon Mac using the Unicorn backend, the earlier write-only
v2 trace gave a 0.56-second late seek with checkpoints versus 2.25 seconds
from the initial snapshot. The v3 trace recorded in 19.37 seconds, including
the post-run index build. These are single-run wall-clock measurements, not
a general performance claim.

## Microsoft TTD comparison

Measured on 2026-10-07 on one Windows 11 26200 machine (24 logical processors): Microsoft TTD 1.11.611 recording
natively (`tools/msttd_record.ps1`, run elevated) against Sogen's recorder in host mode. Replay-side numbers for
Microsoft TTD come from WinDbg 1.2610's `cdb` (`tools/msttd_cdb.ps1`, no elevation). Its instruction counts come
from the TTD Replay SDK (0.9.5): an execute watchpoint over the whole address space fires once per executed step on
every thread (a `rep` iteration is a step; `ReplayResult::InstructionsExecuted` covers only the cursor's thread).
`tools/msttd_count_instructions.js` estimates the same from `sequence:step` positions in cdb, within 0.0005%. Times
are wall clock, including process start; cdb's start (~0.3 s) is subtracted from its operations, so anything under
~0.05 s is noise. Single runs unless noted.

| | `ttd-step-sample` Microsoft | `ttd-step-sample` Sogen | `test-sample` Microsoft | `test-sample` Sogen |
|---|---|---|---|---|
| Native run (no recording) | 0.005 s | | 0.10 s | |
| Instructions recorded | 942,561 (2 threads) | 3,692,281 | 6,873,623 (12 threads) | 30,183,325 |
| Recording time | 0.12 s (3 runs) | 1.37 s (1.91 s before `3ce3b19d`) | 0.68–0.77 s (3 runs) | 12.0 s, 3 runs (20.6 s before `3ce3b19d`) |
| Trace file | 24.0 MiB | 5.8 MiB | 76.0 MiB | 34.1 MiB |
| Trace after zstd 19 | 4.0 MiB | 5.75 MiB | 17.9 MiB | 33.4 MiB |
| Bits per instruction, as stored | 214 | 13.1 | 92.7 | 9.5 |
| Index | 30.4 MiB, built in ~0.2 s | in the trace | 87.5 MiB, ~0.2 s | in the trace (0.06 MiB) |
| Seek to the middle / end | < 0.05 s | | 0.031 / 0.068 s | 0.29 / 0.40 s; 0.012 / 0.042 s after `prepare_seeks` |
| Seek to 40 random positions, mean / median | | | 34–40 / 30–35 ms, with or without the index | 215 / 224 ms; 36 / 30 ms after `prepare_seeks` |
| Registers at 200 random positions (`Trace.cpu_at`, cold, random order), mean / median | | | | 7.0–8.0 / 6.0–6.5 ms |
| Memory at a position (`Trace.memory_at`, stack and recently used addresses), mean / median | | | 31–39 ms (value at a random position) | 5.7 / 0.08 ms |
| Writes / reads in the main image | | | 38 / 3,515, ~0.07 s each | 280 / 19,648, 0.06 / 0.48 s |

Caveats: Sogen's runs execute about 4× the instructions of the native ones (its emulated loader and environment
differ), so compare per instruction. `test-sample` exits 1 natively, and with exit code `0x80000001` under Microsoft
TTD, so that native run may stop earlier than Sogen's; the step sample exits 0 under both. Microsoft's `.run` files
are padded and mostly redundant (zstd shrinks them 4–6×), and its index, needed for fast queries, adds 1.15–1.3× the
trace size. Sogen stores every access value and full checkpoints in that size; Microsoft stores what its replay CPU
needs to re-execute.

Summary: Microsoft TTD records about 7× slower than native (≈10M instructions/s here); Sogen records about 2.5M
instructions/s (1.5M before the recorder work in `3ce3b19d`..`da4cc31f`), roughly 3× slower than its own untraced
emulation (3.9 s) and over 100× slower than native. Per
instruction, Sogen's traces are 10–16× smaller than Microsoft's files as written and 2.3–2.7× smaller than
Microsoft's after zstd, before counting Microsoft's index. Microsoft's seeks are fast on a fresh trace and do not use
the index (timed with `!tt` in cdb from a WinDbg script, `.run` alone or with its `.idx`: the same 34–40 ms mean); its
keyframes are in the trace and much denser than Sogen's 500,000-instruction checkpoints. Sogen's seeks match them only
after `Trace.prepare_seeks` (5.6 s on eight emulators for `test-sample`, a step Microsoft does not need) and are
about 6× slower before that. Looking at a position the way Microsoft's replay does, registers and memory without a
replayable process (`Trace.cpu_at`, `Trace.memory_at`), takes about 6–8 ms on a fresh trace: Microsoft's model of
keyframes holding only CPU registers, with the replay fed recorded memory, applied to Sogen's traces, which already
hold every value read. Address queries are comparable.

### Memory queries and watchpoints

Measured on 2026-10-08 with `tools/msttd_query_times.js` (cdb, Microsoft's `.run` with and without its `.idx`) and
`tools/ttd_query_times.py` (Sogen, cold and after `prepare_seeks` with eight emulators) on the `test-sample` traces
above. Targets come from each trace's main image: its entry point, its first IAT slot, the start and the most accessed
qword of `.data`, and `ntdll!RtlAllocateHeap` (the same host DLL in both). Microsoft's watchpoints are `ba` plus
`g`/`g-` from the trace's start/end, continuing past the exceptions test-sample raises on purpose (each stops the
replay); Sogen's are `next_access`/`previous_access`, which answer offline, plus a seek to the hit. Microsoft's trace
has 6.9M instructions, Sogen's 30.2M, so Sogen's queries cover over 4× more events. Single runs, milliseconds.

| | Microsoft, no index | Microsoft, index | Sogen, cold | Sogen, prepared |
|---|---|---|---|---|
| All accesses to `.data` (1,584 bytes) | 89 | 89 | 72 | 77 |
| All accesses to a qword (2-170 hits) | 81-99 | 71-84 | 22-99 | 17-117 |
| All executions of `RtlAllocateHeap` (6,520 / 16,915) | 100 | 97 | 383 | 303 |
| Execute watchpoint, forward (entry / `RtlAllocateHeap`) | 159 / 4 | 160 / 2 | 7 + 198 / 18 + 51 seek | 6 + 17 / 18 + 30 seek |
| Execute watchpoint, backward | 568 / 614 | 406 / 621 | 164 + 12 / 2 + 390 seek | 124 + 12 / 2 + 85 seek |
| Read/write watchpoints, forward | 7-426 | 6-439 | 6-58 + 12-224 seek | 0-49 + 12-33 seek |
| Read/write watchpoints, backward | 71-615 | 70-598 | 5-193 + 11-312 seek | 2-193 + 11-86 seek |
| Value of a qword at a random position (seek + read) | 31-39 | 32-38 | 139-208 | 26-32 |
| The same offline, from `Trace.history` (bytes accessed so far) | | | 22-42 | 6-17 |

The index changes little at this size: Microsoft's unindexed queries scan the 76 MiB trace in under 0.1 s. Where Sogen
answers a query offline it is as fast or faster; where the answer needs the emulator at a position (a value at a
position, landing on a watchpoint hit), Sogen pays a seek, which is 4-6× Microsoft's until the trace is prepared.

## Binary Ninja TTD adapter comparison

The current `DbgEngTTDAdapter` exposes reverse go/step into/step over/step
return; position get/set; memory access queries by address and time range;
next/previous memory access; next/previous register write; call queries; and
timeline events. This POC implements seek, reverse instruction stepping by
seek, read/write/execute queries by address and time range, and next/previous
access queries in the trace library. Register-write, call, and timeline-event
indexes and a Binary Ninja adapter remain future work.

Read, write, and execute hooks can each be disabled at recording time with
`--ttd-no-read-trace`, `--ttd-no-write-trace`, and
`--ttd-no-execute-trace`. All three are enabled by default. Disabling a kind
omits its events and page index entries; queries for that kind return no
results. On `test/ttd_xor_string_sample.c`, a write-only recording completed
2,214,469 instructions and contained 289,135 write events, zero read events,
and zero execute events. Write and execute events are both needed for the
self-modifying-code query on a stored trace. A write-only trace can instead
use `--ttd-scan-selfmod` if deterministic replay succeeds. Replay scans
(`--ttd-scan-selfmod`, `--ttd-buffers`) need recorded writes and skip any
read and execute events in the trace.
The same PE with only write tracing disabled produced 550,117 reads,
2,214,453 executes, and zero writes.

Each access event records its instruction position and guest instruction
pointer (`ip`) alongside address, width, and access kind. Execute events also
record the actual instruction bytes, so self-modified code can be decoded
without reading the final memory image. Register reads and writes are derived
by the taint pass from each decoded instruction; they are not stored in the
trace. Guest register values are still replay-only state.

To do: record all call instructions and their targets, then resolve exported
API calls and optional symbols during indexing. Decode selected API arguments
and returns after symbols and calling conventions are known. This is separate
from the current memory access trace.

The initial snapshot skips PE/process/OS setup. A seek from a periodic
checkpoint reexecutes at most one checkpoint interval, assuming the run reaches
each interval boundary. Reaching a checkpoint still requires its compressed
snapshot to be read and deserialized.

## String and packed-code cross-checks

FLOSS (FLARE Obfuscated String Solver) 3.1.1 was run on two x64 PE fixtures:

- FLOSS's `test-decode-from-global64.exe` fixture (SHA-256
  `b9b60720984894c2376a3dea442c566ed7e41095e745283f5a45ac19fcffdfdf`)
  produced two `decoded_strings` entries for `hello world`. Sogen completed
  emulation with status 0 and recovered `hello world` at guest addresses
  `0x408030` and `0x1018ce8a0` during trace replay.
- `test/ttd_xor_string_sample.c` compiled with MinGW (SHA-256
  `4b81b2748535d94e16311a57b143982fa3b9e18a84a9cf06a816c0f0f5019a3d`)
  constructs and then clears `XOR_DECODED_TRANSIENT_SECRET_12345`. Sogen
  recovered it at address `0x140005000`, trace position `0x21967b`. FLOSS
  found no decoded string in this optimized, inlined fixture. The scanners
  have different execution and heuristic coverage.

UPX 5.2.1 packed `test/ttd_dynamic_sample.c` into a x64 PE (SHA-256
`5e4d76e3302a0a1806e8c16b7bab16183b037f6a2e4224f8e275d2925f7030cc`).
Sogen completed the packed program with status 0. `--ttd-selfmod` reported
84 address ranges, including writes by the UPX stub at `0x140008338` to
`0x140001000` before execution of `0x140001000`, plus the fixture's own
generated code at `0x104920000`. This verifies the write-before-execute
query on a real packer, but the program itself is a benign test fixture.

A public ZIP named for SHA-256
`1d4322dbad293847de14eca09bee5056eaede7ce178490e101642bf1f5875e37`
was inspected statically. Its extracted payload matched that hash and was a
32-bit .NET PE, so it was not used for a Sogen x64 runtime claim.

## Packed sample pilot

Seven x64 PE files from a user-provided Malpedia sample archive passed
`upx -t`. Five were executables; two were DLLs loaded by a benign x64
`LoadLibraryA` harness. They were emulated in separate, network-disabled
Docker runs with bounded instruction counts, one vCPU, and read tracing
disabled. The archive's family labels were not independently verified. The
raw binaries, roots, traces, and dumps were kept outside the Git repository.

| Archive family | Input SHA-256 | First write-to-execute address | Write step | Execute step | Dump SHA-256 |
| --- | --- | --- | --- | --- | --- |
| `win.brbbot` | `a7e036dc7ca28573d34f34b200b1b13343f017ce13d9bb5a6cce4395f39c92bb` | `0x140003f94` | `0x749937` | `0x8e9267` | `bbef309c1cda9d3c13df1d55fe68fe64a553b50d3433b048cd8fa4d4e8c1082c` |
| `win.reynolds` | `6bd8a0291b268d32422139387864f15924e1db05dbef8cc75a6677f8263fa11d` | `0x1400094fc` | `0x96e658` | `0xd680e8` | `3b381e4ca1ae18d7005a1fa101e0a56f075d4dfb54140ea6c2ec282b89bb4a91` |
| `win.valley_rat` | `fc97ad46767a45f4e59923f96d15ec5b680a33f580af7cc4e320fb9963933f26` | `0x1400235f8` | `0xac190b` | `0x204a084` | `eff91e554544d9f12ea4c227f00ecc8e20bf3b0aefeb947581eacb58971268a2` |
| `win.blackbyte` | `796531b6bc24d389750d5db0dc3596456b7f050d3bac280f31563ae362e9f120` | `0x14003f1b8` | `0x19dba96` | `0x3c15c1a` | `47d94dbe0ac78be2b7abbd3c2f7983c2a7b47dc25ac815431b2f116fec4ef32d` |
| `win.catb` DLL | `3661ff2a050ad47fdc451aed18b88444646bb3eb6387b07f4e47d0306aac6642` | `0x104a71784` | `0x471325` | `0x819a16` | `7f505a8802164862b19517929b7a48442df16299c6fb45058d80a3d2669516ee` |
| `win.kimsuky` DLL | `0a4f2cff4d4613c08b39c9f18253af0fd356697368eecddf7c0fa560386377e6` | `0x104a99948` | `0x6bc76c` | `0xe3d20f` | `88120c251dbcc4a3a5383fdc0a912dc0888e2e3c5513d837e7e3cd937594ac35` |

For all six hits, replay to `execute step - 1` reported RIP at the detected
address and dumped the mapped image without missing pages. Offline `upx -d`
produced a reference executable or DLL for each sample: its entry-point RVA
equaled the detected RVA, and its first 16 instruction bytes matched the
memory dump. The input `UPX0` sections have zero raw bytes, while the dumps
contain restored code. DLLs were mapped at `0x104a70000`, not their preferred
base of `0x180000000`, and were dumped using the explicit range options.

The seventh sample, `win.waterminer`
(`db4f825732f27f1163367226c7d565714455f3f51c1cdbd858ed4a0b2335515b`),
stopped at 4,515,906 instructions before its packed entry point. Its loader
searched for `cpu_tromp_SSE2.dll` and reached `NtRaiseHardError`; this is an
emulation coverage limit, not an unpacking result. These tests cover one
packer family only. None of the raw dumps was rebuilt and verified as a
runnable PE, and no payload completion is claimed.
