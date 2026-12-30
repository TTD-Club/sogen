#include "host_path.hpp"

#include <platform/compiler.hpp>

#ifdef OS_WINDOWS
#include "finally.hpp"
#include "string.hpp"
#include "win.hpp"

#include <string>
#include <string_view>
#include <vector>
#endif

namespace sogen::utils
{
#ifdef OS_WINDOWS
    std::filesystem::path to_host_api_path(const std::filesystem::path& path)
    {
        constexpr size_t longest_plain_path = MAX_PATH - 12;
        constexpr std::wstring_view extended_prefix = LR"(\\?\)";
        constexpr std::wstring_view unc_prefix = LR"(\\)";
        constexpr std::wstring_view extended_unc_prefix = LR"(\\?\UNC\)";

        if (path.native().size() < longest_plain_path || path.native().starts_with(extended_prefix))
        {
            return path;
        }

        std::error_code ec{};
        const auto native = std::filesystem::absolute(path, ec).lexically_normal().native();
        if (ec)
        {
            return path;
        }

        if (native.starts_with(unc_prefix))
        {
            return std::wstring{extended_unc_prefix} + native.substr(unc_prefix.size());
        }

        return std::wstring{extended_prefix} + native;
    }
#else
    std::filesystem::path to_host_api_path(const std::filesystem::path& path)
    {
        return path;
    }
#endif

#if defined(OS_WINDOWS) && defined(__GLIBCXX__)
    namespace
    {
        // Empty if the path does not exist.
        std::filesystem::path final_path(const std::filesystem::path& path)
        {
            auto* const handle = CreateFileW(to_host_api_path(path).c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                             nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
            if (handle == INVALID_HANDLE_VALUE)
            {
                return {};
            }

            const auto _ = finally([&] { CloseHandle(handle); });

            std::wstring name(MAX_PATH, L'\0');
            auto length = GetFinalPathNameByHandleW(handle, name.data(), static_cast<DWORD>(name.size()), 0);
            if (length >= name.size())
            {
                name.resize(length);
                length = GetFinalPathNameByHandleW(handle, name.data(), static_cast<DWORD>(name.size()), 0);
            }

            name.resize(length < name.size() ? length : 0);
            return name;
        }

        // Gives the trailing components that name the same entries the spelling they have on disk. A link or a short
        // name ends the comparison, and the components above it keep their spelling.
        std::filesystem::path spell_as_on_disk(const std::filesystem::path& path)
        {
            const auto on_disk = final_path(path);
            const auto relative = path.relative_path();
            std::vector<std::filesystem::path> parts(relative.begin(), relative.end());
            const std::vector<std::filesystem::path> disk_parts(on_disk.begin(), on_disk.end());

            auto disk_part = disk_parts.rbegin();
            for (auto part = parts.rbegin(); part != parts.rend() && disk_part != disk_parts.rend(); ++part, ++disk_part)
            {
                if (!string::equals_ignore_case(std::wstring_view{part->native()}, std::wstring_view{disk_part->native()}))
                {
                    break;
                }

                *part = *disk_part;
            }

            auto result = path.root_path();
            for (const auto& part : parts)
            {
                result /= part;
            }

            return result;
        }
    }

    std::filesystem::path canonical(const std::filesystem::path& path, std::error_code& ec)
    {
        const auto result = std::filesystem::canonical(path, ec);
        return ec ? result : spell_as_on_disk(result);
    }

    std::filesystem::path weakly_canonical(const std::filesystem::path& path, std::error_code& ec)
    {
        auto existing = std::filesystem::weakly_canonical(path, ec);
        if (ec)
        {
            return existing;
        }

        std::vector<std::filesystem::path> missing{};
        while (existing.has_relative_path() && final_path(existing).empty())
        {
            missing.push_back(existing.filename());
            existing = existing.parent_path();
        }

        auto result = spell_as_on_disk(existing);
        for (auto part = missing.rbegin(); part != missing.rend(); ++part)
        {
            result /= *part;
        }

        return result;
    }

    void rename(const std::filesystem::path& from, const std::filesystem::path& to, std::error_code& ec)
    {
        ec.clear();
        if (!MoveFileExW(from.c_str(), to.c_str(), MOVEFILE_COPY_ALLOWED | MOVEFILE_REPLACE_EXISTING))
        {
            ec.assign(static_cast<int>(GetLastError()), std::system_category());
        }
    }

    std::filesystem::perms permissions(const std::filesystem::file_status& status)
    {
        using std::filesystem::perms;

        const auto result = status.permissions();
        return result == perms::unknown ? result : result | perms::owner_exec | perms::group_exec | perms::others_exec;
    }
#else
    std::filesystem::path canonical(const std::filesystem::path& path, std::error_code& ec)
    {
        return std::filesystem::canonical(path, ec);
    }

    std::filesystem::path weakly_canonical(const std::filesystem::path& path, std::error_code& ec)
    {
        return std::filesystem::weakly_canonical(path, ec);
    }

    void rename(const std::filesystem::path& from, const std::filesystem::path& to, std::error_code& ec)
    {
        std::filesystem::rename(from, to, ec);
    }

    std::filesystem::perms permissions(const std::filesystem::file_status& status)
    {
        return status.permissions();
    }
#endif
}
