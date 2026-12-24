#pragma once

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <limits>
#include <thread>
#include <stdexcept>

namespace sogen
{
    // A process-tree clock driven by guest instructions. Timed waits advance it without sleeping on the host, so an
    // observation deadline accounts for both executed work and patched sleeps. A zero frequency preserves host clocks.
    class posix_emulation_clock
    {
      public:
        void configure(const uint64_t ticks_per_second, const uint64_t limit_seconds)
        {
            if (ticks_per_second > nanoseconds_per_second)
            {
                throw std::invalid_argument("Virtual clock frequency exceeds one billion ticks per second");
            }
            frequency_ = ticks_per_second;
            ticks_ = 0;
            limit_ticks_ = saturating_multiply(ticks_per_second, limit_seconds);
        }

        bool is_virtual() const
        {
            return frequency_ != 0;
        }

        uint64_t frequency() const
        {
            return frequency_;
        }

        uint64_t ticks() const
        {
            return ticks_;
        }

        uint64_t limit_ticks() const
        {
            return limit_ticks_;
        }

        bool expired() const
        {
            return limit_ticks_ != 0 && ticks_ >= limit_ticks_;
        }

        void count_instruction()
        {
            if (is_virtual() && !expired())
            {
                ++ticks_;
            }
        }

        void wait_for(const std::chrono::nanoseconds duration)
        {
            if (!is_virtual())
            {
                std::this_thread::sleep_for(duration);
                return;
            }
            advance(duration);
        }

        void advance(const std::chrono::nanoseconds duration)
        {
            if (!is_virtual() || duration <= std::chrono::nanoseconds::zero())
            {
                return;
            }
            const auto nanoseconds = static_cast<uint64_t>(duration.count());
            const auto whole = nanoseconds / nanoseconds_per_second;
            const auto fraction = nanoseconds % nanoseconds_per_second;
            auto addition = saturating_multiply(whole, frequency_);
            const auto fractional_ticks =
                (fraction * frequency_ + nanoseconds_per_second - 1) / nanoseconds_per_second;
            addition = saturating_add(addition, fractional_ticks);
            const auto target = saturating_add(ticks_, addition);
            ticks_ = limit_ticks_ == 0 ? target : std::min(target, limit_ticks_);
        }

        uint64_t elapsed_nanoseconds() const
        {
            if (!is_virtual())
            {
                return 0;
            }
            const auto whole = ticks_ / frequency_;
            const auto fraction = ticks_ % frequency_;
            return saturating_add(saturating_multiply(whole, nanoseconds_per_second),
                                  (fraction * nanoseconds_per_second) / frequency_);
        }

        uint64_t realtime_nanoseconds() const
        {
            if (is_virtual())
            {
                return saturating_add(saturating_multiply(virtual_realtime_epoch_seconds, nanoseconds_per_second),
                                      elapsed_nanoseconds());
            }
            const auto now = std::chrono::system_clock::now().time_since_epoch();
            return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
        }

        uint64_t monotonic_nanoseconds() const
        {
            if (is_virtual())
            {
                return elapsed_nanoseconds();
            }
            const auto now = std::chrono::steady_clock::now().time_since_epoch();
            return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
        }

        void restore(const uint64_t frequency, const uint64_t ticks, const uint64_t limit_ticks)
        {
            frequency_ = frequency;
            ticks_ = ticks;
            limit_ticks_ = limit_ticks;
        }

      private:
        static constexpr uint64_t nanoseconds_per_second = 1'000'000'000;
        // Stable, plausible wall-clock epoch; elapsed virtual time is added to it.
        static constexpr uint64_t virtual_realtime_epoch_seconds = 1'700'000'000;
        uint64_t frequency_{};
        uint64_t ticks_{};
        uint64_t limit_ticks_{};

        static uint64_t saturating_add(const uint64_t left, const uint64_t right)
        {
            return right > std::numeric_limits<uint64_t>::max() - left ? std::numeric_limits<uint64_t>::max() : left + right;
        }

        static uint64_t saturating_multiply(const uint64_t left, const uint64_t right)
        {
            return left != 0 && right > std::numeric_limits<uint64_t>::max() / left
                       ? std::numeric_limits<uint64_t>::max()
                       : left * right;
        }
    };
}
