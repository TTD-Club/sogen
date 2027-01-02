#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>

namespace sogen
{
    struct instruction_class
    {
        // Entering another region than that of the instruction before is reported. Not 0.
        uint64_t region{};
        // Report the instruction each time it executes.
        bool report{};
    };

    struct executed_instructions
    {
        uint64_t count{};
        uint64_t current_ip{};
        uint64_t previous_ip{};
    };

    // A run of instructions at consecutive addresses, while its records are in the execution log.
    struct logged_block
    {
        uint32_t count{};
        const uint64_t* addresses{};
        // 0 for an instruction the backend cannot decode.
        const uint8_t* sizes{};
        const uint8_t* bytes{};
        // One per instruction for the reader of the log, 0 at first.
        uint64_t* tags{};
    };

    enum class log_record_type : uint8_t
    {
        read,
        // Logged before the write, which may still fault.
        write,
        // `address` points to the logged_block that begins with its first instruction; `count` instructions of the block
        // before began.
        block,
        // As above, but the block continues after the instruction with the index `value`, which was reported.
        reported,
        // `count` iterations of a repeated instruction: each writes `value` and then starts the next one.
        fill,
        // The same, but each reads from `value` onwards first. The bytes follow, padded to 8.
        copy,
        // Never logged by a backend, for the reader of the log.
        reader = 7,
    };

    struct log_record
    {
        // The index of the instruction that began last.
        static constexpr uint32_t last_index = 0xFFFFFF;

        uint64_t address{};
        uint64_t value{};
        uint32_t info{};
        uint32_t count{};

        log_record_type type() const
        {
            return static_cast<log_record_type>(this->info & 7);
        }

        size_t access_size() const
        {
            return static_cast<size_t>(1) << ((this->info >> 3) & 3);
        }

        bool is_big_endian() const
        {
            return (this->info & (1 << 5)) != 0;
        }

        uint32_t instruction_index() const
        {
            return this->info >> 8;
        }
    };

    // Memory for log_record entries, some followed by data. Its owner may move `next` while no code executes.
    struct execution_log
    {
        // What has to follow `limit`, and what must be free before it after `on_log`.
        static constexpr size_t reserve = size_t{256} * 1024;
        static constexpr size_t min_space = 8192;

        std::byte* next{};
        std::byte* limit{};
    };

    // Counts instructions in translated code, see hook_interface::count_instructions.
    class instruction_counter
    {
      public:
        instruction_counter() = default;
        virtual ~instruction_counter() = default;
        instruction_counter(const instruction_counter&) = delete;
        instruction_counter& operator=(const instruction_counter&) = delete;
        instruction_counter(instruction_counter&&) = delete;
        instruction_counter& operator=(instruction_counter&&) = delete;

        // The instructions that began since the last call, without the reported ones. The addresses are only meaningful if
        // there are any.
        virtual executed_instructions take() = 0;

        // Continues after an instruction at `current_ip`, which followed one at `previous_ip`. Not from within a callback.
        virtual void resume(uint64_t previous_ip, uint64_t current_ip) = 0;

        // The number of instructions to execute before the next one is reported. A block of instructions that already began
        // may still finish.
        virtual void set_budget(uint64_t instructions) = 0;

        // Takes effect at the next block of instructions.
        virtual void report_every_instruction(bool enabled) = 0;
        virtual void report_next_block() = 0;

        // Also reports the next block after the host changes a register.
        virtual void report_register_changes(bool enabled) = 0;

        // Whether the instruction being reported is the first of its block.
        virtual bool reports_block_start() const = 0;

        // Logs the instructions that are not reported, and every guest access to memory. The caller has to provide the
        // memory. `on_log` runs when the log is full or the blocks in it go away. Also reports the next block after the
        // host changes a register. Returns null if that is not possible (now).
        virtual execution_log* start_log(std::function<void()> on_log) = 0;
        virtual void stop_log() = 0;

        // How many instructions of the last block in the log began.
        virtual uint32_t started_instructions() const = 0;
    };
} // namespace sogen
