#pragma once

#include <filesystem>
#include <system_error>

namespace sogen::utils
{
    // Win32 file functions reject a path past MAX_PATH, CreateDirectoryW already past MAX_PATH - 12, unless the
    // process is long path aware, which in turn needs the LongPathsEnabled system policy. The extended-length
    // prefix lifts the limit unconditionally. As in LLVM's widenPath, only a path that needs it gets it, so every
    // other one keeps the form it is logged and compared in.
    std::filesystem::path to_host_api_path(const std::filesystem::path& path);

    // The std::filesystem functions, with libstdc++'s differences on Windows evened out: it keeps the caller's
    // spelling of existing names instead of the one on disk, refuses to replace a file with a directory, and only
    // reports execute permission for file names such as *.exe.
    std::filesystem::path canonical(const std::filesystem::path& path, std::error_code& ec);
    std::filesystem::path weakly_canonical(const std::filesystem::path& path, std::error_code& ec);
    void rename(const std::filesystem::path& from, const std::filesystem::path& to, std::error_code& ec);
    std::filesystem::perms permissions(const std::filesystem::file_status& status);
}
