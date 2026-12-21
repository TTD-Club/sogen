#pragma once

#include <arch_emulator.hpp>
#include <emulator/scoped_hook.hpp>

#include <functional>

namespace sogen::ttd
{
    using timestamp_input_callback = std::function<instruction_hook_continuation(bool rdtscp)>;

    // RDTSC/RDTSCP are host inputs on hardware-backed engines. Native deterministic recording must intercept both;
    // engines without both hooks fail closed instead of silently producing a non-replayable trace.
    void write_host_timestamp_counter(x86_64_emulator& cpu, bool rdtscp);
    scoped_hook hook_timestamp_inputs(x86_64_emulator& cpu, timestamp_input_callback callback);
}
