#pragma once

#include <cstdint>
#include <functional>
#include <utility>
#include <vector>

#include "ttd_replay_observer.hpp"
#include "ttd_session.hpp"

namespace sogen::ttd
{
    // The guest at the start of a trace that is about to be scanned.
    struct scanned_guest
    {
        x86_64_emulator& cpu;
        uint64_t position{};
        // Address and size of the committed memory, without what the host shares with the guest.
        std::vector<std::pair<uint64_t, uint64_t>> committed{};
    };

    // Creates the scan, which must live until the replay ends.
    using scan_factory = std::function<replay_observer&(const scanned_guest&)>;

    // Plays the whole trace back from the file alone (see playback) and shows it to the scan.
    void scan_playback(trace& recorded, const scan_factory& create);

    // The same with replay_to_end on an emulator, which a trace without the data for a playback needs.
    seek_result scan_replay(windows_emulator& win_emu, trace& recorded, const scan_factory& create, bool strict = false);
}
