#pragma once

#include "hook_interface.hpp"
#include "interface.hpp"
#include "memory_interface.hpp"

#include "serialization.hpp"

#include <cstdint>
#include <optional>

namespace sogen
{

    class EMULATOR_INTERFACE emulator : public memory_interface, public hook_interface
    {
      public:
        emulator() = default;
        ~emulator() override = default;

        emulator(const emulator&) = delete;
        emulator& operator=(const emulator&) = delete;

        emulator(emulator&&) = delete;
        emulator& operator=(emulator&&) = delete;

        virtual std::string get_name() const = 0;

        // Whether this backend can drive more than one virtual CPU within a single
        // emulator instance. Requesting more than one vCPU on a backend that returns
        // false is an error at construction time.
        virtual bool supports_multiple_vcpus() const = 0;

        virtual void serialize_state(utils::buffer_serializer& buffer, bool is_snapshot) const = 0;
        virtual void deserialize_state(utils::buffer_deserializer& buffer, bool is_snapshot) = 0;

        // A value that changes, to one no emulator in the process had before, whenever guest memory may have changed
        // through this backend: a write, a mapping or protection change, a state restore, or running guest code.
        // Nothing when the backend does not track it.
        virtual std::optional<uint64_t> get_memory_generation() const
        {
            return std::nullopt;
        }

        // A value that changes whenever the host sets CPU registers (a register write, a register or state restore);
        // guest instructions leave it alone. Nothing when the backend does not track it.
        virtual std::optional<uint64_t> get_register_generation() const
        {
            return std::nullopt;
        }

        // Notes the pages guest instructions write to, from now on. Host writes are not among them. Returns false when the
        // backend cannot do that.
        virtual bool track_written_pages(bool /*enabled*/)
        {
            return false;
        }

        // The addresses of the pages noted since the last call, in no particular order.
        virtual std::vector<uint64_t> take_written_pages()
        {
            return {};
        }

        // Drops whatever the backend translated from code in [address, address + size), for callers that change code
        // bytes in ways the backend might not notice. Backends without a translation cache ignore it.
        virtual void flush_translations(uint64_t /*address*/, uint64_t /*size*/)
        {
        }

        // Snapshot files are restored by a new process, unlike the in-process state other serialization users restore.
        virtual void ensure_restorable_in_new_process() const
        {
        }
    };

} // namespace sogen
