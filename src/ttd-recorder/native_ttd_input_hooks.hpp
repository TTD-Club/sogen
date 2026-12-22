#pragma once

#include <arch_emulator.hpp>
#include <emulator/scoped_hook.hpp>

#include <cstddef>
#include <functional>
#include <cstdint>
#include <span>

namespace sogen::ttd
{
    using timestamp_input_callback = std::function<instruction_hook_continuation(bool rdtscp)>;
    class native_input_hasher
    {
      public:
        native_input_hasher(x86_64_emulator& cpu, uint64_t call);

        void add(uint64_t value);
        void add_memory(uint64_t address, uint64_t size);
        uint64_t value() const;

      private:
        void add_bytes(std::span<const std::byte> bytes);

        x86_64_emulator& cpu_;
        uint64_t hash_{1469598103934665603ULL};
    };


    // RDTSC/RDTSCP are host inputs on hardware-backed engines. Native deterministic recording must intercept both;
    // engines without both hooks fail closed instead of silently producing a non-replayable trace.
    void write_timestamp_counter(x86_64_emulator& cpu, bool rdtscp, uint64_t value);
    void write_host_timestamp_counter(x86_64_emulator& cpu, bool rdtscp);
    scoped_hook hook_timestamp_inputs(x86_64_emulator& cpu, timestamp_input_callback callback);
}
