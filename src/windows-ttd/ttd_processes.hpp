#pragma once

#include <memory>
#include <optional>
#include <string>

#include <windows_emulator.hpp>

#include "ttd_format.hpp"

namespace sogen::ttd
{
    // Other processes run on the host's time, so what they answer (that a child has exited, what its memory holds) is
    // input a replay cannot ask for again. While this records, the emulator's process manager is asked as before and its
    // answers are logged.
    class process_recording
    {
      public:
        process_recording() = default;
        process_recording(const process_recording&) = delete;
        process_recording& operator=(const process_recording&) = delete;
        ~process_recording();

        // Logs into `inputs` until stop().
        void start(windows_emulator& win_emu, process_inputs& inputs);
        void stop();

      private:
        windows_emulator* emu_{};
    };

    // Has the recorded answers given instead of the process manager's, each at the virtual time it was recorded.
    void replay_processes(windows_emulator& win_emu, std::shared_ptr<const process_inputs> recorded);

    // Why a replay stopped: it asked the process manager something the recording did not.
    std::optional<std::string> process_replay_error(const windows_emulator& win_emu);
}
