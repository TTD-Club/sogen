#include "std_include.hpp"

#include <emulator_utils.hpp>
#include <file_system.hpp>
#include <filesystem/guest_file.hpp>
#include <windows_objects.hpp>

#include <cstdlib>
#include <fstream>
#include <random>
#include <set>

#include <sys/stat.h>

namespace sogen
{
    struct file_system_test_access
    {
        static std::filesystem::path translate(const file_system& fs, const windows_path& path)
        {
            if (!path.is_absolute())
            {
                throw std::runtime_error("Only absolute paths can be translated: " + path.string());
            }

            return fs.translate(path).value_or(std::filesystem::path{});
        }
    };
} // namespace sogen

namespace sogen::test
{
    namespace
    {
        void write_host_file(const std::filesystem::path& path, const std::string_view contents)
        {
            std::ofstream stream(path, std::ios::binary);
            stream.write(contents.data(), static_cast<std::streamsize>(contents.size()));
        }

        std::string read_host_file(const std::filesystem::path& path)
        {
            std::ifstream stream(path, std::ios::binary);
            return {std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
        }

        std::string read_guest_file(const guest_file& file, const size_t size)
        {
            std::string contents(size, '\0');
            contents.resize(file.read(std::as_writable_bytes(std::span(contents))));
            return contents;
        }

        bool host_directory_is_case_sensitive(const std::filesystem::path& directory)
        {
            const auto probe = directory / "SogenCaseProbe";
            std::error_code ec{};

            write_host_file(probe, "probe");
            if (!std::filesystem::exists(probe, ec))
            {
                return false;
            }

            const auto lowercase_resolves = std::filesystem::exists(directory / "sogencaseprobe", ec);
            std::filesystem::remove(probe, ec);

            return !lowercase_resolves;
        }

        class FileSystemTest : public testing::Test
        {
          protected:
            void SetUp() override
            {
                this->root = std::filesystem::temp_directory_path() /
                             ("sogen-file-system-test-" + std::to_string(std::random_device{}()) + std::to_string(std::random_device{}()));
                std::filesystem::create_directories(this->root / "c" / "windows");
                std::filesystem::create_directories(this->root / "a");
                std::filesystem::create_directories(this->root / "mapped" / "deep");
                std::filesystem::create_directories(this->root / "other");
                this->root = std::filesystem::canonical(this->root);

                write_host_file(this->root / "c" / "x.txt", "root");
                write_host_file(this->root / "mapped" / "x.txt", "mapped");
                write_host_file(this->root / "other" / "y.txt", "other");
                write_host_file(this->root / "single.txt", "single");
            }

            void TearDown() override
            {
                std::error_code ec{};
                std::filesystem::remove_all(this->root, ec);
            }

            std::filesystem::path root{};
        };

        class CaseSensitiveFileSystemTest : public FileSystemTest
        {
          protected:
            void SetUp() override
            {
                FileSystemTest::SetUp();

                if (!host_directory_is_case_sensitive(this->root))
                {
                    GTEST_SKIP() << "host filesystem is case insensitive";
                }
            }
        };
    }

    TEST_F(FileSystemTest, ParentComponentsResolveInGuestSpace)
    {
        file_system fs{this->root};
        fs.map(windows_path{'c', {u"mnt"}}, this->root / "mapped");

        EXPECT_EQ(this->root / "a" / "a.txt", file_system_test_access::translate(fs, windows_path{'a', {u"..", u"..", u"..", u"a.txt"}}));
        EXPECT_EQ(this->root / "a" / "a.txt",
                  file_system_test_access::translate(fs, windows_path{'a', {u"b", u"..", u"..", u"b", u"..", u"a.txt"}}));
        EXPECT_EQ(this->root / "c" / "x.txt", file_system_test_access::translate(fs, windows_path{'c', {u"mnt", u"..", u"x.txt"}}));
        EXPECT_EQ(this->root / "c" / "x.txt", file_system_test_access::translate(fs, windows_path{'c', {u"mnt", u"..", u"..", u"x.txt"}}));
    }

    TEST_F(FileSystemTest, ReplacedFilesAreReadWithTheirReplacement)
    {
        const windows_path existing{'c', {u"x.txt"}};
        const windows_path missing{'c', {u"windows", u"missing.dll"}};
        const std::string_view text = "replacement";
        const auto bytes = std::as_bytes(std::span(text));
        const auto contents = std::make_shared<const std::vector<std::byte>>(bytes.begin(), bytes.end());

        file_system fs{this->root, filesystem_mode::read_write};
        fs.set_file_replacement([&](const windows_path& path) { return path == existing || path == missing ? contents : nullptr; });
        for (const auto& path : {existing, missing})
        {
            const auto info = fs.stat(path);
            ASSERT_TRUE(info);
            EXPECT_EQ(static_cast<int64_t>(text.size()), info->st_size);

            std::vector<std::byte> data{};
            ASSERT_TRUE(fs.read_file(path, &data));
            EXPECT_EQ(*contents, data);

            const auto opened = fs.open(path, u"rb");
            ASSERT_TRUE(opened.file);
            ASSERT_TRUE(opened.file->seek(-4, SEEK_END));
            std::array<std::byte, 8> tail{};
            EXPECT_EQ(4u, opened.file->read(tail));
            EXPECT_TRUE(std::ranges::equal(std::span(tail).first(4), bytes.last(4)));
            EXPECT_EQ(0u, opened.file->read(tail));
        }

        {
            const auto writable = fs.open(existing, u"r+b");
            ASSERT_TRUE(writable.file);
            EXPECT_EQ(4, writable.file->size());
        }
        EXPECT_FALSE(std::filesystem::exists(this->root / "c" / "windows" / "missing.dll"));

        fs.set_file_replacement({});
        EXPECT_FALSE(fs.stat(missing));
        EXPECT_EQ(4, fs.stat(existing)->st_size);
    }

    TEST_F(FileSystemTest, DeepestMountWins)
    {
        file_system fs{this->root};
        fs.map(windows_path{'c', {u"mnt"}}, this->root / "mapped");
        fs.map(windows_path{'c', {u"mnt", u"deep"}}, this->root / "other");
        fs.map(windows_path{'c', {u"mnt", u"exact.txt"}}, this->root / "single.txt");

        EXPECT_EQ(this->root / "mapped" / "sub" / "a.txt",
                  file_system_test_access::translate(fs, windows_path{'c', {u"mnt", u"sub", u"a.txt"}}));
        EXPECT_EQ(this->root / "other" / "y.txt", file_system_test_access::translate(fs, windows_path{'c', {u"mnt", u"deep", u"y.txt"}}));
        EXPECT_EQ(this->root / "single.txt", file_system_test_access::translate(fs, windows_path{'c', {u"mnt", u"exact.txt"}}));

        const auto result = fs.open(windows_path{'c', {u"mnt", u"exact.txt"}}, u"rb");
        ASSERT_TRUE(result.file);
        EXPECT_EQ(6, result.file->size());
    }

    TEST_F(FileSystemTest, HostPathsLongerThanMaxPathAreReachable)
    {
        const std::u16string component(100, u'd');
        const windows_path guest_directory{'a', {component, component, component}};

        auto host_directory = this->root / "a" / component / component / component;
#ifdef OS_WINDOWS
        host_directory = LR"(\\?\)" + host_directory.wstring();
#endif
        std::filesystem::create_directories(host_directory);
        write_host_file(host_directory / "file.txt", "deep");

        file_system fs{this->root, filesystem_mode::read_write};

        const auto opened = fs.open(guest_directory / u"file.txt", u"rb");
        ASSERT_TRUE(opened.file);
        EXPECT_EQ(4, opened.file->size());

        const auto entries = fs.list_directory(guest_directory);
        ASSERT_EQ(1, entries.size());
        EXPECT_EQ(u"file.txt", entries.front().name);

        EXPECT_EQ(STATUS_SUCCESS, fs.create_directory(guest_directory / u"created"));
        EXPECT_TRUE(fs.stat(guest_directory / u"created"));
    }

    TEST_F(FileSystemTest, UnknownDrivesDoNotResolve)
    {
        file_system fs{this->root};

        EXPECT_TRUE(file_system_test_access::translate(fs, windows_path{'z', {u"x.txt"}}).empty());
        EXPECT_FALSE(fs.stat(windows_path{'z', {}}));

        const auto result = fs.open(windows_path{'z', {u"x.txt"}}, u"wb");
        EXPECT_FALSE(result.file);
        EXPECT_EQ(STATUS_OBJECT_PATH_NOT_FOUND, result.status);
        EXPECT_FALSE(std::filesystem::exists(this->root / "z"));
    }

    TEST_F(FileSystemTest, DrivesComeFromMounts)
    {
        file_system fs{this->root};
        EXPECT_EQ((std::set<char>{'a', 'c'}), fs.list_drives());

        fs.map(windows_path{'d', {}}, this->root / "other");
        EXPECT_EQ((std::set<char>{'a', 'c', 'd'}), fs.list_drives());
        EXPECT_EQ(this->root / "other" / "y.txt", file_system_test_access::translate(fs, windows_path{'d', {u"y.txt"}}));
    }

    TEST_F(FileSystemTest, ListingIncludesChildMounts)
    {
        file_system fs{this->root};
        fs.map(windows_path{'c', {u"mnt"}}, this->root / "mapped");
        fs.map(windows_path{'c', {u"windows"}}, this->root / "single.txt");
        fs.map(windows_path{'c', {u"missing"}}, this->root / "does-not-exist");

        std::map<std::u16string, bool> entries{};
        for (const auto& entry : fs.list_directory(windows_path{'c', {}}))
        {
            EXPECT_FALSE(entries.contains(entry.name));
            entries[entry.name] = entry.is_directory;
        }

        EXPECT_EQ((std::map<std::u16string, bool>{{u"mnt", true}, {u"windows", false}, {u"x.txt", false}}), entries);
        auto names = fs.list_directory_names(windows_path{'c', {}});
        std::ranges::sort(names);
        EXPECT_EQ((std::vector<std::u16string>{u"mnt", u"windows", u"x.txt"}), names);
    }

    TEST_F(FileSystemTest, FoldersAboveADeeperMountExist)
    {
        file_system fs{this->root};
        fs.map(windows_path{'c', {u"tools", u"deep", u"tool.exe"}}, this->root / "single.txt");
        fs.map(windows_path{'c', {u"absent", u"deep"}}, this->root / "does-not-exist");

        for (const auto& folder : {windows_path{'c', {u"tools"}}, windows_path{'c', {u"tools", u"deep"}}})
        {
            const auto folder_stat = fs.stat(folder);
            ASSERT_TRUE(folder_stat);
            EXPECT_TRUE((folder_stat->st_mode & S_IFMT) == S_IFDIR);
        }

        const auto tools = fs.stat(windows_path{'c', {u"tools"}})->st_ino;
        const auto deep = fs.stat(windows_path{'c', {u"tools", u"deep"}})->st_ino;
        const auto tool = fs.stat(windows_path{'c', {u"tools", u"deep", u"tool.exe"}})->st_ino;
        EXPECT_NE(tools, deep);
        EXPECT_NE(tools, tool);
        EXPECT_NE(deep, tool);
        EXPECT_EQ(tools, fs.stat(windows_path{'c', {u"Tools"}})->st_ino);

        EXPECT_FALSE(fs.stat(windows_path{'c', {u"absent"}}));

        auto names = fs.list_directory_names(windows_path{'c', {}});
        std::ranges::sort(names);
        EXPECT_EQ((std::vector<std::u16string>{u"tools", u"windows", u"x.txt"}), names);

        const auto entries = fs.list_directory(windows_path{'c', {u"tools"}});
        ASSERT_EQ(1u, entries.size());
        EXPECT_EQ(u"deep", entries.front().name);
        EXPECT_TRUE(entries.front().is_directory);
        ASSERT_TRUE(entries.front().stat);
        EXPECT_EQ(deep, entries.front().stat->st_ino);
    }

    TEST_F(FileSystemTest, RenameAcrossMountsCopiesFile)
    {
        file_system fs{this->root, filesystem_mode::read_write};
        fs.map(windows_path{'c', {u"mnt"}}, this->root / "mapped", filesystem_mode::read_write);

        EXPECT_EQ(STATUS_SUCCESS, fs.rename(windows_path{'c', {u"mnt", u"x.txt"}}, windows_path{'c', {u"moved.txt"}}));
        EXPECT_FALSE(std::filesystem::exists(this->root / "mapped" / "x.txt"));
        EXPECT_EQ("mapped", read_host_file(this->root / "c" / "moved.txt"));

        EXPECT_EQ(STATUS_NOT_SAME_DEVICE, fs.rename(windows_path{'c', {u"moved.txt"}}, windows_path{'a', {u"moved.txt"}}));
        EXPECT_EQ(STATUS_NOT_SAME_DEVICE, fs.rename(windows_path{'c', {u"mnt", u"deep"}}, windows_path{'c', {u"deep"}}));
    }

    TEST_F(FileSystemTest, DirectoryMountPointsCannotBeRemovedOrRenamed)
    {
        file_system fs{this->root, filesystem_mode::read_write};
        fs.map(windows_path{'c', {u"mnt"}}, this->root / "mapped", filesystem_mode::read_write);

        EXPECT_EQ(STATUS_ACCESS_DENIED, fs.remove(windows_path{'c', {u"mnt"}}));
        EXPECT_EQ(STATUS_ACCESS_DENIED, fs.remove(windows_path{'c', {}}));
        EXPECT_EQ(STATUS_ACCESS_DENIED, fs.rename(windows_path{'c', {u"mnt"}}, windows_path{'c', {u"renamed"}}));
        EXPECT_TRUE(std::filesystem::exists(this->root / "mapped" / "x.txt"));
    }

    TEST_F(FileSystemTest, FileMountsCanBeRemovedAndRenamed)
    {
        file_system fs{this->root, filesystem_mode::read_write};
        fs.map(windows_path{'c', {u"single.txt"}}, this->root / "single.txt", filesystem_mode::read_write);
        fs.map(windows_path{'c', {u"other.txt"}}, this->root / "other" / "y.txt", filesystem_mode::read_write);

        EXPECT_EQ(STATUS_SUCCESS, fs.rename(windows_path{'c', {u"x.txt"}}, windows_path{'c', {u"single.txt"}}));
        EXPECT_FALSE(std::filesystem::exists(this->root / "c" / "x.txt"));
        EXPECT_EQ("root", read_host_file(this->root / "single.txt"));

        EXPECT_EQ(STATUS_SUCCESS, fs.rename(windows_path{'c', {u"other.txt"}}, windows_path{'c', {u"moved.txt"}}));
        EXPECT_FALSE(std::filesystem::exists(this->root / "other" / "y.txt"));
        EXPECT_EQ("other", read_host_file(this->root / "c" / "moved.txt"));

        EXPECT_EQ(STATUS_SUCCESS, fs.remove(windows_path{'c', {u"single.txt"}}));
        EXPECT_FALSE(std::filesystem::exists(this->root / "single.txt"));
    }

    TEST_F(FileSystemTest, ReadOnlyMountsRejectWrites)
    {
        file_system fs{this->root, filesystem_mode::read_only};
        fs.map(windows_path{'c', {u"mnt"}}, this->root / "mapped", filesystem_mode::read_write);

        const windows_path existing{'c', {u"x.txt"}};
        const windows_path missing{'c', {u"new.txt"}};

        EXPECT_FALSE(fs.is_writable(existing));
        EXPECT_TRUE(fs.open(existing, u"rb").file);
        EXPECT_EQ(STATUS_ACCESS_DENIED, fs.open(existing, u"r+b").status);
        EXPECT_EQ(STATUS_ACCESS_DENIED, fs.open(existing, u"ab").status);
        EXPECT_EQ(STATUS_ACCESS_DENIED, fs.open(missing, u"wb").status);
        EXPECT_EQ(STATUS_ACCESS_DENIED, fs.create_directory(windows_path{'c', {u"dir"}}));
        EXPECT_EQ(STATUS_ACCESS_DENIED, fs.remove(existing));
        EXPECT_EQ(STATUS_ACCESS_DENIED, fs.rename(existing, missing));
        EXPECT_EQ(STATUS_ACCESS_DENIED, fs.rename(windows_path{'c', {u"mnt", u"x.txt"}}, missing));
        EXPECT_EQ(STATUS_ACCESS_DENIED, fs.rename(existing, windows_path{'c', {u"mnt", u"moved.txt"}}));

        EXPECT_FALSE(std::filesystem::exists(this->root / "c" / "new.txt"));
        EXPECT_FALSE(std::filesystem::exists(this->root / "c" / "dir"));
        EXPECT_EQ("root", read_host_file(this->root / "c" / "x.txt"));
        EXPECT_EQ("mapped", read_host_file(this->root / "mapped" / "x.txt"));

        const windows_path writable{'c', {u"mnt", u"new.txt"}};
        EXPECT_TRUE(fs.is_writable(writable));
        EXPECT_TRUE(fs.open(writable, u"wb").file);
        EXPECT_EQ(STATUS_SUCCESS, fs.create_directory(windows_path{'c', {u"mnt", u"dir"}}));
        EXPECT_EQ(STATUS_SUCCESS, fs.remove(writable));
    }

    TEST_F(FileSystemTest, NestedDirectoriesRespectMountsAndRejectFileAncestors)
    {
        file_system fs{this->root, filesystem_mode::read_only};
        fs.map(windows_path{u"C:\\mnt"}, this->root / "mapped", filesystem_mode::read_write);

        const windows_path directory{u"C:\\mnt\\parent\\child"};
        EXPECT_EQ(STATUS_SUCCESS, fs.create_directories(directory));
        EXPECT_EQ(STATUS_SUCCESS, fs.create_directories(directory));
        EXPECT_TRUE(std::filesystem::is_directory(this->root / "mapped" / "parent" / "child"));
        EXPECT_EQ(STATUS_OBJECT_PATH_NOT_FOUND, fs.create_directories(windows_path{u"C:\\mnt\\x.txt\\child"}));
        EXPECT_EQ(STATUS_ACCESS_DENIED, fs.create_directories(windows_path{u"C:\\parent\\child"}));
        EXPECT_FALSE(std::filesystem::exists(this->root / "c" / "parent"));
    }

    TEST_F(FileSystemTest, CopyOnWriteRootKeepsChangesInItsLayerAcrossInstances)
    {
        const auto layer = this->root / "layer";
        write_host_file(this->root / "c" / "deleted.txt", "deleted");

        const windows_path modified{'c', {u"x.txt"}};
        const windows_path deleted{'c', {u"deleted.txt"}};
        constexpr std::string_view contents = "changed";

        {
            file_system fs{this->root, filesystem_mode::copy_on_write, layer};
            guest_file file{fs, modified, u"wb", fs.open(modified, u"wb").file};
            ASSERT_TRUE(file);
            ASSERT_EQ(contents.size(), file.write(std::as_bytes(std::span(contents))));
            ASSERT_TRUE(file.flush());
            ASSERT_EQ(STATUS_SUCCESS, fs.remove(deleted));
        }

        file_system fs{this->root, filesystem_mode::copy_on_write, layer};
        EXPECT_EQ(contents, read_guest_file(guest_file{fs, modified, u"rb", fs.open_read(modified).file}, 16));
        EXPECT_FALSE(fs.stat(deleted));

        EXPECT_EQ("root", read_host_file(this->root / "c" / "x.txt"));
        EXPECT_EQ("deleted", read_host_file(this->root / "c" / "deleted.txt"));
        EXPECT_EQ(contents, read_host_file(layer / "c" / "upper" / "x.txt"));
    }

    TEST_F(FileSystemTest, ReadOnlyFileMountOverridesDownloadedAndCopyOnWriteVersions)
    {
        const auto layer = this->root / "layer";
        const windows_path path{'c', {u"x.txt"}};
        {
            file_system fs{this->root, filesystem_mode::copy_on_write, layer};
            guest_file file{fs, path, u"wb", fs.open(path, u"wb").file};
            ASSERT_TRUE(file);
            constexpr std::string_view contents = "game-layer";
            ASSERT_EQ(contents.size(), file.write(std::as_bytes(std::span(contents))));
            ASSERT_TRUE(file.flush());
        }

        const auto bundled = this->root / "bundled.dll";
        write_host_file(bundled, "apk-version");
        file_system fs{this->root, filesystem_mode::copy_on_write, layer};
        fs.map(path, bundled, filesystem_mode::read_only);
        write_host_file(this->root / "c" / "x.txt", "new-download");

        guest_file file{fs, path, u"rb", fs.open_read(path).file};
        ASSERT_TRUE(file);
        EXPECT_EQ("apk-version", read_guest_file(file, 32));
        EXPECT_EQ(STATUS_ACCESS_DENIED, fs.open(path, u"wb").status);
        EXPECT_EQ(STATUS_ACCESS_DENIED, fs.remove(path));
        EXPECT_EQ("game-layer", read_host_file(layer / "c" / "upper" / "x.txt"));
        EXPECT_EQ("new-download", read_host_file(this->root / "c" / "x.txt"));
        EXPECT_EQ("apk-version", read_host_file(bundled));
    }

    TEST_F(FileSystemTest, RootLayerRequiresCopyOnWriteRoot)
    {
        EXPECT_THROW(file_system(this->root, filesystem_mode::copy_on_write), std::runtime_error);
        EXPECT_THROW(file_system({}, filesystem_mode::copy_on_write, this->root / "layer"), std::runtime_error);
        EXPECT_THROW(file_system(this->root, filesystem_mode::read_write, this->root / "layer"), std::runtime_error);
    }

    TEST_F(FileSystemTest, CreatedEntriesKeepTheGuestSpelling)
    {
        file_system fs{this->root, filesystem_mode::read_only};
        fs.map(windows_path{'c', {u"mnt"}}, this->root / "mapped", filesystem_mode::read_write);

        ASSERT_EQ(STATUS_SUCCESS, fs.create_directory(windows_path{u"C:\\Mnt\\RiotClientElectron"}));
        ASSERT_TRUE(fs.open(windows_path{u"C:\\MNT\\RiotClientElectron\\Snapshot_Blob.bin"}, u"wb").file);

        std::set<std::string> names{};
        for (const auto& entry : std::filesystem::directory_iterator(this->root / "mapped"))
        {
            names.insert(entry.path().filename().string());
        }
        EXPECT_TRUE(names.contains("RiotClientElectron"));
        EXPECT_EQ("Snapshot_Blob.bin",
                  std::filesystem::directory_iterator(this->root / "mapped" / "RiotClientElectron")->path().filename());

        EXPECT_TRUE(fs.stat(windows_path{u"c:\\mnt\\riotclientelectron\\snapshot_blob.bin"}));
    }

    TEST_F(FileSystemTest, ExplicitMountReplacesRootDrive)
    {
        file_system fs{this->root, filesystem_mode::read_only};
        fs.map(windows_path{'c', {}}, this->root / "mapped", filesystem_mode::read_write);

        EXPECT_EQ(this->root / "mapped" / "x.txt", file_system_test_access::translate(fs, windows_path{'c', {u"x.txt"}}));
        EXPECT_TRUE(fs.is_writable(windows_path{'c', {u"x.txt"}}));
        EXPECT_FALSE(fs.is_writable(windows_path{'a', {u"x.txt"}}));
    }

    TEST_F(FileSystemTest, HandlesReportWriteAccess)
    {
        file_system fs{this->root, filesystem_mode::read_write};
        const windows_path path{'c', {u"x.txt"}};

        const guest_file reader{fs, path, u"rb", fs.open(path, u"rb").file};
        const guest_file writer{fs, path, u"r+b", fs.open(path, u"r+b").file};
        const guest_file directory{fs, windows_path{'c', {}}};

        EXPECT_FALSE(reader.is_writable());
        EXPECT_TRUE(writer.is_writable());
        EXPECT_FALSE(directory.is_writable());
    }

    TEST_F(FileSystemTest, DeferredOperationsRunOnClose)
    {
        file_system fs{this->root, filesystem_mode::read_write};
        const windows_path source{'c', {u"x.txt"}};
        const windows_path target{'c', {u"renamed.txt"}};

        {
            guest_file file{fs, source, u"rb", fs.open(source, u"rb").file};
            file.defer_rename(target);
        }

        EXPECT_FALSE(std::filesystem::exists(this->root / "c" / "x.txt"));
        EXPECT_EQ("root", read_host_file(this->root / "c" / "renamed.txt"));

        {
            guest_file file{fs, target, u"rb", fs.open(target, u"rb").file};
            file.set_delete_on_close(true);
        }

        EXPECT_FALSE(std::filesystem::exists(this->root / "c" / "renamed.txt"));
    }

    TEST_F(FileSystemTest, SnapshotRestoreKeepsWrittenContents)
    {
        file_system fs{this->root, filesystem_mode::read_write};
        const windows_path path{'c', {u"new.bin"}};
        constexpr std::string_view contents = "snapshot";

        guest_file file{fs, path, u"w+b", fs.open(path, u"w+b").file};
        ASSERT_TRUE(file);
        ASSERT_EQ(contents.size(), file.write(std::as_bytes(std::span(contents))));
        ASSERT_TRUE(file.flush());
        ASSERT_TRUE(file.seek_to(4));

        utils::buffer_serializer serializer{};
        serializer.write(file);

        utils::buffer_deserializer deserializer{serializer};
        deserializer.register_factory<file_system_wrapper>([&] { return file_system_wrapper{fs}; });

        guest_file restored{};
        deserializer.read(restored);

        ASSERT_TRUE(restored);
        EXPECT_EQ(4, restored.tell());
        EXPECT_EQ("shot", read_guest_file(restored, 16));
        EXPECT_EQ(contents, read_host_file(this->root / "c" / "new.bin"));
    }

    TEST_F(FileSystemTest, SnapshotRestoreRecreatesAFileWhoseFoldersWereDeletedLater)
    {
        file_system fs{this->root, filesystem_mode::read_write};
        std::filesystem::create_directories(this->root / "c" / "gone" / "deeper");
        write_host_file(this->root / "c" / "gone" / "deeper" / "x.txt", "saved");
        const windows_path path{'c', {u"gone", u"deeper", u"x.txt"}};

        utils::buffer_serializer serializer{};

        {
            const guest_file file{fs, path, u"rb", fs.open(path, u"rb").file};
            ASSERT_TRUE(file);
            serializer.write(file);
        }

        std::filesystem::remove_all(this->root / "c" / "gone");

        utils::buffer_deserializer deserializer{serializer};
        deserializer.register_factory<file_system_wrapper>([&] { return file_system_wrapper{fs}; });

        guest_file restored{};
        deserializer.read(restored);

        EXPECT_TRUE(restored);
        EXPECT_TRUE(std::filesystem::is_regular_file(this->root / "c" / "gone" / "deeper" / "x.txt"));
    }

    TEST_F(FileSystemTest, DirectoryHandleStateIgnoresEntriesAddedOnTheHost)
    {
        file_system fs{this->root, filesystem_mode::read_only};
        const windows_path path{'c', {u"windows"}};
        const auto host_directory = this->root / "c" / "windows";

        const auto get_state = [](const guest_file& file) {
            utils::buffer_serializer serializer{};
            serializer.write(file);
            return serializer.move_buffer();
        };

        const auto recorded = get_state(guest_file{fs, path});
        for (size_t i = 0; i < 300; ++i)
        {
            write_host_file(host_directory / ("a-rather-long-file-name-to-grow-the-folder-" + std::to_string(i)), {});
        }
        std::filesystem::create_directory(host_directory / "subdirectory");

        EXPECT_EQ(recorded, get_state(guest_file{fs, path}));

        utils::buffer_deserializer deserializer{recorded};
        deserializer.register_factory<file_system_wrapper>([&] { return file_system_wrapper{fs}; });
        guest_file restored{};
        deserializer.read(restored);
        EXPECT_EQ(recorded, get_state(restored));
    }

    TEST_F(FileSystemTest, FileRestoredInAnotherRootUsesThatRoot)
    {
        const auto other_root = this->root / "other";
        std::filesystem::create_directories(other_root / "c");
        write_host_file(other_root / "c" / "x.txt", "other");
        file_system saved_fs{this->root, filesystem_mode::read_only};
        file_system restored_fs{other_root, filesystem_mode::read_only};
        const windows_path path{'c', {u"x.txt"}};

        const auto get_state = [](const file& object) {
            utils::buffer_serializer serializer{};
            object.serialize_object(serializer);
            return serializer.move_buffer();
        };

        file saved{};
        saved.name = u"c:\\x.txt";
        saved.host_path = file_system_test_access::translate(saved_fs, path);
        saved.handle = guest_file{saved_fs, path, u"rb", saved_fs.open(path, u"rb").file};
        const auto state = get_state(saved);

        utils::buffer_deserializer deserializer{state};
        deserializer.register_factory<file_system_wrapper>([&] { return file_system_wrapper{restored_fs}; });
        file restored{};
        restored.deserialize_object(deserializer);

        EXPECT_EQ(restored.host_path, file_system_test_access::translate(restored_fs, path));
        EXPECT_EQ(state, get_state(restored));
    }

    TEST_F(FileSystemTest, SnapshotRestoreKeepsDeletePendingAndItsPosixOwner)
    {
        file_system saved_fs{this->root, filesystem_mode::read_write};
        file_system restored_fs{this->root, filesystem_mode::read_write};
        const windows_path path{'c', {u"x.txt"}};

        utils::buffer_serializer serializer{};

        {
            guest_file setter{saved_fs, path, u"rb", saved_fs.open(path, u"rb").file};
            const guest_file other{saved_fs, path, u"rb", saved_fs.open(path, u"rb").file};
            setter.mark_delete_pending(true);

            serializer.write(setter);
            serializer.write(other);
            setter.cancel_delete();
        }

        utils::buffer_deserializer deserializer{serializer};
        deserializer.register_factory<file_system_wrapper>([&] { return file_system_wrapper{restored_fs}; });

        guest_file restored_setter{};
        guest_file restored_other{};
        deserializer.read(restored_setter);
        deserializer.read(restored_other);

        EXPECT_TRUE(restored_other.is_delete_pending());
        EXPECT_TRUE(restored_fs.is_delete_pending(path));

        restored_setter = {};
        EXPECT_FALSE(std::filesystem::exists(this->root / "c" / "x.txt"));
        EXPECT_FALSE(restored_fs.is_delete_pending(path));
    }

    TEST_F(FileSystemTest, SnapshotRestoreRequiresWritableMountForPendingWrites)
    {
        file_system saved_fs{this->root, filesystem_mode::read_write};
        file_system read_only_fs{this->root, filesystem_mode::read_only};
        const windows_path path{'c', {u"x.txt"}};

        const auto get_restore_error = [](const guest_file& file, file_system& fs) -> std::string {
            utils::buffer_serializer serializer{};
            serializer.write(file);

            utils::buffer_deserializer deserializer{serializer};
            deserializer.register_factory<file_system_wrapper>([&] { return file_system_wrapper{fs}; });

            try
            {
                guest_file restored{};
                deserializer.read(restored);
                return {};
            }
            catch (const std::runtime_error& e)
            {
                return e.what();
            }
        };

        const guest_file reader{saved_fs, path, u"rb", saved_fs.open(path, u"rb").file};
        EXPECT_EQ("", get_restore_error(reader, read_only_fs));

        const guest_file writer{saved_fs, path, u"r+b", saved_fs.open(path, u"r+b").file};
        EXPECT_NE(std::string::npos, get_restore_error(writer, read_only_fs).find("with a writable handle"));

        guest_file deleter{saved_fs, path, u"rb", saved_fs.open(path, u"rb").file};
        deleter.set_delete_on_close(true);
        EXPECT_NE(std::string::npos, get_restore_error(deleter, read_only_fs).find("with delete-on-close set"));
        deleter.set_delete_on_close(false);

        guest_file renamer{saved_fs, path, u"rb", saved_fs.open(path, u"rb").file};
        renamer.defer_rename(windows_path{'c', {u"renamed.txt"}});
        EXPECT_NE(std::string::npos, get_restore_error(renamer, read_only_fs).find("with a pending rename"));
    }

    // Guest names ignore case: entries the host keeps in another case are found, and new entries take the guest's case.
    TEST(FileSystemCaseTest, NamesKeepTheirCase)
    {
        const auto root =
            std::filesystem::temp_directory_path() / ("sogen-case-" + std::to_string(::testing::UnitTest::GetInstance()->random_seed()));
        std::filesystem::remove_all(root);
        std::filesystem::create_directories(root / "c" / "MixedDir");
        std::ofstream(root / "c" / "MixedDir" / "File.TXT").put('x');

        file_system fs{root, filesystem_mode::read_write};
        const auto found = fs.translate(windows_path('c', {u"mixeddir", u"file.txt"})).value_or(std::filesystem::path{});
        EXPECT_TRUE(std::filesystem::exists(found));
        EXPECT_EQ(std::filesystem::canonical(found).filename(), "File.TXT");
        EXPECT_EQ(fs.true_case(u"C:\\MIXEDDIR\\FILE.txt"), u"\\MixedDir\\File.TXT");

        const auto created = fs.translate_for_creation(windows_path('c', {u"mixeddir", u"newname.txt"}), u"C:\\mixeddir\\NewName.txt");
        EXPECT_EQ(created.filename(), "NewName.txt");
        EXPECT_TRUE(std::filesystem::equivalent(created.parent_path(), root / "c" / "MixedDir"));

        // An existing entry keeps its name, unless a rename changes only its case.
        const auto existing = fs.translate_for_creation(windows_path('c', {u"mixeddir", u"file.txt"}), u"C:\\mixeddir\\FILE.txt");
        EXPECT_TRUE(std::filesystem::equivalent(existing, root / "c" / "MixedDir" / "File.TXT"));
        const auto renamed = fs.translate_for_creation(windows_path('c', {u"mixeddir", u"file.txt"}), u"C:\\mixeddir\\FILE.txt", true);
        EXPECT_EQ(renamed.filename(), "FILE.txt");

        const auto names = [&] {
            std::set<std::filesystem::path> result{};
            for (const auto& entry : std::filesystem::directory_iterator(root / "c" / "MixedDir"))
            {
                result.insert(entry.path().filename());
            }
            return result;
        };

        EXPECT_TRUE(fs.open(windows_path('c', {u"mixeddir", u"created.txt"}), u"ab", u"C:\\mixeddir\\Created.txt").file);
        EXPECT_EQ(STATUS_SUCCESS, fs.create_directory(windows_path('c', {u"mixeddir", u"subdir"}), u"SubDir"));
        EXPECT_EQ(STATUS_SUCCESS,
                  fs.rename(windows_path('c', {u"mixeddir", u"file.txt"}), windows_path('c', {u"mixeddir", u"file.txt"}), u"FILE.txt"));
        EXPECT_EQ(names(), (std::set<std::filesystem::path>{"Created.txt", "SubDir", "FILE.txt"}));

        std::filesystem::remove_all(root);
    }

    TEST_F(FileSystemTest, MissingPathsKeepTheRequestedSpelling)
    {
        file_system fs{this->root, filesystem_mode::read_write};

        EXPECT_EQ(this->root / "c" / "new.txt", file_system_test_access::translate(fs, windows_path{'c', {u"new.txt"}}));
        EXPECT_EQ(this->root / "c" / "absent" / "deeper" / "new.txt",
                  file_system_test_access::translate(fs, windows_path{'c', {u"absent", u"deeper", u"new.txt"}}));

        ASSERT_TRUE(fs.open(windows_path{'c', {u"new.txt"}}, u"wb").file);
        EXPECT_TRUE(std::filesystem::exists(this->root / "c" / "new.txt"));

        EXPECT_EQ(STATUS_SUCCESS, fs.create_directory(windows_path{'c', {u"made"}}));
        EXPECT_TRUE(std::filesystem::is_directory(this->root / "c" / "made"));
    }

    TEST_F(CaseSensitiveFileSystemTest, HostFilesResolveRegardlessOfCase)
    {
        write_host_file(this->root / "c" / "PROPSYS.dll.mun", "resource");
        file_system fs{this->root};

        EXPECT_EQ(this->root / "c" / "PROPSYS.dll.mun", file_system_test_access::translate(fs, windows_path{'c', {u"propsys.dll.mun"}}));

        const auto result = fs.open(windows_path{'c', {u"propsys.dll.mun"}}, u"rb");
        ASSERT_TRUE(result.file);
        EXPECT_EQ(8, result.file->size());

        EXPECT_TRUE(fs.stat(windows_path{'c', {u"propsys.dll.mun"}}));
    }

    TEST_F(CaseSensitiveFileSystemTest, ADistinctCasedSiblingDoesNotDisableRecovery)
    {
        write_host_file(this->root / "mapped" / "CaseProbe", "upper");
        write_host_file(this->root / "mapped" / "cASEpROBE", "lower");
        write_host_file(this->root / "mapped" / "Mixed.txt", "content");
        file_system fs{this->root};
        fs.map(windows_path{'d', {}}, this->root / "mapped");

        EXPECT_EQ(this->root / "mapped" / "Mixed.txt", file_system_test_access::translate(fs, windows_path{'d', {u"mixed.txt"}}));
    }

    TEST_F(CaseSensitiveFileSystemTest, ADirectoryMountWithATrailingSeparatorRecoversCase)
    {
        write_host_file(this->root / "c" / "Mixed.txt", "content");
        file_system fs{this->root};
        fs.map(windows_path{'d', {}}, this->root / "c" / "");

        EXPECT_EQ(this->root / "c" / "Mixed.txt", file_system_test_access::translate(fs, windows_path{'d', {u"mixed.txt"}}));
    }

#ifdef OS_WINDOWS
    TEST_F(FileSystemTest, DriveRootCanBeMounted)
    {
        const auto* windows_directory_name = std::getenv("WINDIR");
        ASSERT_NE(nullptr, windows_directory_name);
        const std::filesystem::path windows_directory{windows_directory_name};
        const auto drive_root = windows_directory.root_path();
        std::error_code ec{};
        file_system fs{this->root};
        fs.map(windows_path{'d', {}}, drive_root);
        const auto host_path = file_system_test_access::translate(fs, windows_path{'d', {windows_directory.filename().u16string()}});

        EXPECT_TRUE(std::filesystem::equivalent(host_path, windows_directory, ec));
    }
#endif

    TEST_F(CaseSensitiveFileSystemTest, IntermediateDirectoriesResolveRegardlessOfCase)
    {
        std::filesystem::create_directories(this->root / "c" / "WinSxS" / "Manifests");
        write_host_file(this->root / "c" / "WinSxS" / "Manifests" / "Common-Controls.manifest", "manifest");
        file_system fs{this->root, filesystem_mode::read_write};

        EXPECT_EQ(this->root / "c" / "WinSxS" / "Manifests" / "Common-Controls.manifest",
                  file_system_test_access::translate(fs, windows_path{'c', {u"winsxs", u"manifests", u"common-controls.manifest"}}));
        EXPECT_TRUE(fs.open(windows_path{'c', {u"winsxs", u"manifests", u"common-controls.manifest"}}, u"rb").file);

        EXPECT_EQ(this->root / "c" / "WinSxS" / "Manifests" / "new.manifest",
                  file_system_test_access::translate(fs, windows_path{'c', {u"winsxs", u"manifests", u"new.manifest"}}));
        EXPECT_EQ(STATUS_SUCCESS, fs.create_directory(windows_path{'c', {u"winsxs", u"policies"}}));
        EXPECT_TRUE(std::filesystem::is_directory(this->root / "c" / "WinSxS" / "policies"));
    }

    TEST_F(CaseSensitiveFileSystemTest, AmbiguousMatchesResolveDeterministically)
    {
        write_host_file(this->root / "c" / "Ambiguous.txt", "upper");
        write_host_file(this->root / "c" / "aMBIGUOUS.txt", "lower");
        file_system fs{this->root};

        EXPECT_EQ(this->root / "c" / "Ambiguous.txt", file_system_test_access::translate(fs, windows_path{'c', {u"ambiguous.txt"}}));

        write_host_file(this->root / "c" / "ambiguous.txt", "exact");
        EXPECT_EQ(this->root / "c" / "ambiguous.txt", file_system_test_access::translate(fs, windows_path{'c', {u"ambiguous.txt"}}));
        EXPECT_EQ("exact", read_host_file(file_system_test_access::translate(fs, windows_path{'c', {u"ambiguous.txt"}})));
    }

    TEST_F(CaseSensitiveFileSystemTest, CaseRecoveryStaysInsideTheMount)
    {
        std::filesystem::create_directories(this->root / "Escape");
        write_host_file(this->root / "Escape" / "secret.txt", "secret");
        file_system fs{this->root};

        const windows_path escaping{'c', {u"..", u"escape", u"secret.txt"}};
        EXPECT_EQ(this->root / "c" / "escape" / "secret.txt", file_system_test_access::translate(fs, escaping));
        EXPECT_FALSE(fs.open(escaping, u"rb").file);
    }
} // namespace sogen::test
