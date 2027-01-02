#pragma once

#include <cstdint>

#include "ttd_trace.hpp"

namespace sogen::ttd
{
    // Sees what the guest does in a replay, each event once and in the recorded order.
    class replay_observer
    {
      public:
        replay_observer() = default;
        virtual ~replay_observer() = default;

        replay_observer(const replay_observer&) = delete;
        replay_observer& operator=(const replay_observer&) = delete;
        replay_observer(replay_observer&&) = delete;
        replay_observer& operator=(replay_observer&&) = delete;

        // Before the instruction runs: memory has all earlier writes.
        virtual void on_execute(const access_event& event) = 0;
        // Before memory has the written bytes. `number` is the event's.
        virtual void on_write(const access_event& event, uint64_t number) = 0;
        // Memory that was mapped, unmapped or discarded.
        virtual void on_mapping_change(uint64_t address, uint64_t size) = 0;
        // After the last event, at position `step`.
        virtual void on_end(uint64_t step) = 0;
    };
}
