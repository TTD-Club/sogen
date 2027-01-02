#include "ttd_counted_guest.hpp"
#include "ttd_trace.hpp"

#include <sstream>
#include <stdexcept>
#include <utility>

namespace sogen::ttd
{
    counted_guest::counted_guest(x86_64_emulator& cpu, instruction_handler on_instruction)
        : cpu_(cpu),
          on_instruction_(std::move(on_instruction)),
          counter_(
              cpu.count_instructions([this](cpu_interface&, const uint64_t address, const size_t size) { this->report(address, size); },
                                     [](uint64_t) { return instruction_class{.region = 1}; }))
    {
        if (!counter_)
        {
            throw std::runtime_error("This CPU backend cannot count instructions");
        }
    }

    void counted_guest::set_position(const uint64_t position)
    {
        this->count();
        position_ = position;
    }

    uint64_t counted_guest::position() const
    {
        this->count();
        return position_;
    }

    void counted_guest::watch_instructions(const bool enabled)
    {
        counter_->report_every_instruction(enabled);
    }

    void counted_guest::run_to(const uint64_t position)
    {
        target_ = position;
        trapped_ = false;
        while (!trapped_ && this->position() < position)
        {
            const auto before = position_;
            counter_->resume(previous_ip_, current_ip_);
            this->set_budget();
            cpu_.start();
            if (this->position() == before)
            {
                break;
            }
        }
        if (this->position() != position)
        {
            std::ostringstream text;
            text << "TTD replay diverged from the recording: the guest stopped at position " << std::hex << position_ << " (RIP "
                 << cpu_.read_instruction_pointer() << ") instead of " << position;
            throw divergence_error(text.str());
        }
    }

    void counted_guest::trap()
    {
        trapped_ = true;
        cpu_.stop();
    }

    void counted_guest::count() const
    {
        const auto executed = counter_->take();
        if (executed.count)
        {
            position_ += executed.count;
            previous_ip_ = executed.previous_ip;
            current_ip_ = executed.current_ip;
        }
    }

    void counted_guest::set_budget()
    {
        counter_->set_budget(target_ - this->position());
    }

    void counted_guest::report(const uint64_t address, const size_t size)
    {
        if (trapped_ || this->position() >= target_)
        {
            cpu_.stop();
            return;
        }
        ++position_;
        previous_ip_ = std::exchange(current_ip_, address);
        this->set_budget();
        on_instruction_(address, size);
    }
}
