#pragma once

#include "analysis_reporter.hpp"

#include <native_memory_artifact.hpp>
#include <windows_emulator.hpp>

#include <filesystem>
#include <memory>
#include <set>

namespace sogen
{
    struct memory_artifact_reporter_options
    {
        std::filesystem::path output_directory{};
        uint64_t max_dump_bytes{32ULL << 20};
        uint64_t max_process_bytes{256ULL << 20};
        uint64_t max_total_bytes{512ULL << 20};
        bool capture_process{};
    };

    std::unique_ptr<analysis_reporter> create_memory_artifact_reporter(
        windows_emulator& emu, memory_artifact_reporter_options options);
} // namespace sogen
