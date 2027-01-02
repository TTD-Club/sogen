#include "ttd_selfmod_scan.hpp"

#include <algorithm>
#include <stdexcept>

namespace sogen::ttd
{
    namespace
    {
        constexpr uint64_t page_size = 0x1000;
        constexpr size_t maximum_hits = 256;

        uint64_t last_byte(const uint64_t address, const uint64_t size)
        {
            return address + std::min(size - 1, UINT64_MAX - address);
        }
    }

    replay_selfmod_scanner::replay_selfmod_scanner(x86_64_emulator& cpu, trace& recorded, const uint64_t capture_address,
                                                   const size_t capture_size, const size_t capture_wave)
        : cpu_(cpu),
          recorded_(recorded),
          capture_address_(capture_address),
          capture_size_(capture_size),
          capture_wave_(capture_wave)
    {
        if (!(recorded_.access_mask() & static_cast<uint64_t>(access_kind::write)))
        {
            throw std::runtime_error("TTD replay scans require a trace recorded with write events");
        }
    }

    void replay_selfmod_scanner::on_mapping_change(const uint64_t address, const uint64_t size)
    {
        if (!size)
        {
            return;
        }
        const auto last = last_byte(address, size);
        const auto first_page = address / page_size;
        const auto last_page = last / page_size;
        for (auto it = writers_.begin(); it != writers_.end();)
        {
            if (it->first >= first_page && it->first <= last_page)
            {
                page_latest_write_.erase(it->first);
                reported_page_writes_.erase(it->first);
                it = writers_.erase(it);
            }
            else
            {
                ++it;
            }
        }
    }

    void replay_selfmod_scanner::on_write(const access_event& event, const uint64_t number)
    {
        const auto address = event.address;
        const auto size = event.size;
        const auto last = last_byte(address, size);
        for (uint64_t byte = address; byte <= last; ++byte)
        {
            auto [it, inserted] = writers_.try_emplace(byte / page_size);
            if (inserted)
            {
                it->second.first_number = number;
            }
            it->second.bytes[(byte % page_size) / 64] |= uint64_t{1} << (byte % 64);
            page_latest_write_[byte / page_size] = number + 1;
            if (byte == UINT64_MAX)
            {
                break;
            }
        }
        last_write_number_ = number;
        ++verified_writes_;
    }

    void replay_selfmod_scanner::on_execute(const access_event& event)
    {
        const auto address = event.address;
        const auto size = event.size;
        if (!size || hits_.size() >= maximum_hits)
        {
            return;
        }
        const auto last = last_byte(address, size);
        for (uint64_t byte = address; byte <= last; ++byte)
        {
            const auto page = writers_.find(byte / page_size);
            if (page != writers_.end() && (page->second.bytes[(byte % page_size) / 64] & (uint64_t{1} << (byte % 64))))
            {
                const auto reported = reported_page_writes_.find(byte / page_size);
                const auto latest = page_latest_write_.at(byte / page_size);
                if (reported != reported_page_writes_.end() && reported->second >= latest)
                {
                    continue;
                }
                const auto first_number = reported == reported_page_writes_.end() ? page->second.first_number : reported->second;
                const auto writer_number = recorded_.latest_write_to_byte(byte / page_size, byte, first_number, last_write_number_);
                if (!writer_number)
                {
                    continue;
                }
                reported_page_writes_[byte / page_size] = latest;
                const auto writer = recorded_.event_at(*writer_number);
                const auto hit = self_modifying_hit{.address = address,
                                                    .size = size,
                                                    .write_step = writer.step,
                                                    .write_ip = writer.ip,
                                                    .execute_step = event.step,
                                                    .execute_ip = event.ip,
                                                    .executions = 1};
                if (hits_.size() + 1 == capture_wave_ && capture_size_)
                {
                    this->capture();
                }
                hits_.push_back(hit);
                return;
            }
            if (byte == UINT64_MAX)
            {
                break;
            }
        }
    }

    void replay_selfmod_scanner::capture()
    {
        captured_memory_.resize(capture_size_);
        for (size_t offset = 0; offset < capture_size_; offset += page_size)
        {
            const auto length = std::min<size_t>(page_size, capture_size_ - offset);
            if (!cpu_.try_read_memory(capture_address_ + offset, captured_memory_.data() + offset, length))
            {
                std::fill_n(captured_memory_.data() + offset, length, uint8_t{0});
                ++missing_capture_pages_;
            }
        }
    }
}
