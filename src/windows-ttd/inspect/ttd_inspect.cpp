// ttd-inspect: reads a Sogen TTD trace with the reader alone (no emulator, no CPU backend).
//
//   ttd-inspect TRACE                                summary
//   ttd-inspect TRACE exceptions                     exceptions dispatched to user mode
//   ttd-inspect TRACE calls-to ADDRESS|module!name   entries into a function, with call sites and returns
//   ttd-inspect TRACE branches ADDRESS SIZE [jumps]  indirect call (and jump) targets in a range
//   ttd-inspect TRACE memory POSITION ADDRESS SIZE       memory bytes (`??` where the history has no evidence)

#include <algorithm>
#include <ttd_trace.hpp>

#include <cstdio>
#include <exception>
#include <string>
#include <stdexcept>
#include <string_view>
#include <vector>


#include <span>
namespace
{
    using sogen::ttd::is_trace_file;
    using sogen::ttd::trace;

    uint64_t parse_number(const std::string& text)
    {
        return std::stoull(text, nullptr, 0);
    }

    uint64_t resolve(trace& recorded, const std::string& text)
    {
        if (text.find('!') == std::string::npos)
        {
            return parse_number(text);
        }
        for (const auto& found : recorded.find_exports(text))
        {
            if (found.symbol->forwarder.empty())
            {
                return found.module->base + found.symbol->rva;
            }
        }
        throw std::runtime_error("No export " + text);
    }

    std::string position_text(const uint64_t position)
    {
        return position == UINT64_MAX ? "-" : std::to_string(position);
    }

    std::string hex_text(const std::string_view text)
    {
        constexpr std::string_view digits = "0123456789abcdef";
        std::string encoded{};
        encoded.reserve(text.size() * 2);
        for (const auto value : std::as_bytes(std::span(text)))
        {
            const auto byte = static_cast<uint8_t>(value);
            encoded.push_back(digits[byte >> 4]);
            encoded.push_back(digits[byte & 0x0f]);
        }
        return encoded;
    }

    std::string hex_bytes(const std::span<const std::byte> bytes)
    {
        constexpr std::string_view digits = "0123456789abcdef";
        std::string encoded{};
        encoded.reserve(bytes.size() * 2);
        for (const auto value : bytes)
        {
            const auto byte = std::to_integer<uint8_t>(value);
            encoded.push_back(digits[byte >> 4U]);
            encoded.push_back(digits[byte & 0xFU]);
        }
        return encoded;
    }

    std::string json_string(const std::string_view value)
    {
        std::string result{"\""};
        for (const auto character : value)
        {
            switch (character)
            {
            case '\\':
                result += "\\\\";
                break;
            case '"':
                result += "\\\"";
                break;
            case '\n':
                result += "\\n";
                break;
            case '\r':
                result += "\\r";
                break;
            case '\t':
                result += "\\t";
                break;
            default:
                if (static_cast<unsigned char>(character) < 0x20)
                {
                    constexpr std::string_view digits = "0123456789abcdef";
                    result += "\\u00";
                    result.push_back(digits[(static_cast<unsigned char>(character) >> 4U) & 0xFU]);
                    result.push_back(digits[static_cast<unsigned char>(character) & 0xFU]);
                }
                else
                {
                    result.push_back(character);
                }
            }
        }
        result.push_back('"');
        return result;
    }

    std::string hex_list(const std::vector<std::string>& values)
    {
        std::string encoded = std::to_string(values.size()) + ":";
        for (size_t index = 0; index < values.size(); ++index)
        {
            if (index)
            {
                encoded.push_back(',');
            }
            encoded += hex_text(values[index]);
        }
        return encoded;
    }

    void summary(trace& recorded)
    {
        const auto& metadata = recorded.metadata();
        std::printf("id            %s\n", recorded.id().c_str());
        std::printf("version       %u\n", recorded.version());
        std::printf("positions     %llu-%llu\n", static_cast<unsigned long long>(recorded.start_position()),
                    static_cast<unsigned long long>(metadata.instruction_count));
        std::printf("events        %llu\n", static_cast<unsigned long long>(metadata.event_count));
        std::printf("access mask   0x%llx\n", static_cast<unsigned long long>(recorded.access_mask()));
        std::printf("checkpoints   %zu\n", recorded.checkpoints().size() + 1);
        std::printf("modules       %zu\n", recorded.modules().size());
        std::printf("threads       %zu\n", recorded.threads().names.size());
        std::printf("syscalls      %zu\n", recorded.syscalls().size());
        std::printf("images        %zu\n", recorded.process_images().size());
        std::printf("snapshots     %zu\n", recorded.register_snapshots().size());
        std::printf("network       %zu\n", recorded.native_network_events().events.size());
        if (const auto platform = recorded.manifest_value("platform"))
        {
            std::printf("platform      %.*s\n", static_cast<int>(platform->size()), platform->data());
        }
        if (const auto replay = recorded.manifest_value("replay"))
        {
            std::printf("replay        %.*s\n", static_cast<int>(replay->size()), replay->data());
        }
    }

    void manifest(const trace& recorded)
    {
        for (const auto& [key, value] : recorded.manifest())
        {
            std::printf("%s=%s\n", key.c_str(), value.c_str());
        }
    }

    void images(const trace& recorded)
    {
        std::printf("%-12s\texecutable\targuments\tenvironment\n", "position");
        for (const auto& image : recorded.process_images())
        {
            const auto executable = hex_text(image.executable);
            const auto arguments = hex_list(image.arguments);
            const auto environment = hex_list(image.environment);
            std::printf("%-12llu\t%s\t%s\t%s\n", static_cast<unsigned long long>(image.step), executable.c_str(),
                        arguments.c_str(), environment.c_str());
        }
    }

    void network(const trace& recorded)
    {
        for (const auto& event : recorded.native_network_events().events)
        {
            const auto action = json_string(event.action);
            const auto protocol = json_string(event.protocol);
            const auto local = json_string(event.local_address);
            const auto remote = json_string(event.remote_address);
            const auto hostname = json_string(event.hostname);
            const auto payload = hex_bytes(event.payload);
            std::printf(
                "{\"schema\":1,\"pid\":%u,\"position\":%llu,\"socket\":%llu,\"action\":%s,\"protocol\":%s,"
                "\"local\":%s,\"remote\":%s,\"hostname\":%s,\"bytes\":%llu,\"error\":%d,\"blocked\":%s,"
                "\"payload_hex\":\"%s\"}\n",
                event.process_id, static_cast<unsigned long long>(event.step),
                static_cast<unsigned long long>(event.socket_id), action.c_str(), protocol.c_str(), local.c_str(),
                remote.c_str(), hostname.c_str(), static_cast<unsigned long long>(event.byte_count), event.error,
                event.blocked ? "true" : "false", payload.c_str());
        }
    }

    void modules(const trace& recorded)
    {
        std::printf("%-18s %-12s %-12s %s\n", "base", "size", "load", "path");
        for (const auto& module : recorded.modules())
        {
            std::printf("0x%016llx 0x%-10llx %-12llu %s\n", static_cast<unsigned long long>(module.base),
                        static_cast<unsigned long long>(module.size), static_cast<unsigned long long>(module.load_step),
                        module.path.c_str());
        }
    }

    void syscalls(const trace& recorded)
    {
        const auto registers = recorded.syscall_registers();
        std::printf("%-12s %-8s %-18s %-18s %-18s %-18s %-18s %s\n", "position", "id", "result", "arg0", "arg1", "arg2",
                    "arg3", "name");
        for (size_t i = 0; i < recorded.syscalls().size(); ++i)
        {
            const auto& syscall = recorded.syscalls()[i];
            const auto name = recorded.syscall_name(syscall.id).value_or(std::string_view{});
            const sogen::ttd::syscall_register_entry empty{};
            const auto& entry = i < registers.size() ? registers[i] : empty;
            std::printf("%-12llu %-8u 0x%016llx 0x%016llx 0x%016llx 0x%016llx 0x%016llx %.*s\n",
                        static_cast<unsigned long long>(syscall.step), syscall.id, static_cast<unsigned long long>(syscall.result),
                        static_cast<unsigned long long>(entry.arguments[0]), static_cast<unsigned long long>(entry.arguments[1]),
                        static_cast<unsigned long long>(entry.arguments[2]), static_cast<unsigned long long>(entry.arguments[3]),
                        static_cast<int>(name.size()), name.data());
        }
    }

    void threads(const trace& recorded)
    {
        std::printf("%-12s %-8s %s\n", "position", "thread", "name");
        for (const auto& entry : recorded.threads().switches)
        {
            const auto found = recorded.threads().names.find(entry.thread_id);
            const auto name = found == recorded.threads().names.end() ? std::string_view{} : std::string_view{found->second};
            std::printf("%-12llu %-8u %.*s\n", static_cast<unsigned long long>(entry.step), entry.thread_id,
                        static_cast<int>(name.size()), name.data());
        }
    }

    void events(trace& recorded, const uint64_t first, const uint64_t count)
    {
        const auto event_count = recorded.metadata().event_count;
        if (first > event_count || count > event_count - first)
        {
            throw std::out_of_range("event range exceeds the trace");
        }
        std::printf("%-12s %-12s %-12s %-18s %-18s %-8s %s\n", "number", "position", "kind", "ip", "address", "size", "data");
        for (uint64_t number = first; number < first + count; ++number)
        {
            const auto event = recorded.event_at(number);
            std::printf("%-12llu %-12llu %-12s 0x%016llx 0x%016llx %-8llu ",
                        static_cast<unsigned long long>(number), static_cast<unsigned long long>(event.step),
                        sogen::ttd::access_kind_name(event.kind), static_cast<unsigned long long>(event.ip),
                        static_cast<unsigned long long>(event.address), static_cast<unsigned long long>(event.size));
            for (size_t index = 0; index < std::min<size_t>(event.size, event.payload.size()); ++index)
            {
                std::printf("%02x", event.payload[index]);
            }
            std::putchar('\n');
        }
    }

    void memory(trace& recorded, const uint64_t position, const uint64_t address, const uint64_t size)
    {
        for (const auto value : recorded.memory_at(position, address, size))
        {
            if (value)
            {
                std::printf("%02x", *value);
            }
            else
            {
                std::fputs("??", stdout);
            }
        }
        std::putchar('\n');
    }

    void calls_to(trace& recorded, const uint64_t address)
    {
        std::printf("%-12s %-12s %-12s %-18s %-8s %s\n", "call", "entry", "return", "site", "thread", "kind");
        for (const auto& call : recorded.calls_to(address))
        {
            std::printf("%-12s %-12llu %-12s 0x%016llx %-8u %s\n", position_text(call.step).c_str(),
                        static_cast<unsigned long long>(call.entry_step), position_text(call.return_step).c_str(),
                        static_cast<unsigned long long>(call.site), call.thread_id, call.is_call ? "call" : "other");
        }
    }

    void exceptions(trace& recorded)
    {
        std::printf("%-12s %-12s %-8s %-10s %s\n", "position", "raised", "thread", "code", "address");
        for (const auto& exception : recorded.exceptions())
        {
            std::printf("%-12llu %-12s %-8u 0x%08x 0x%016llx\n", static_cast<unsigned long long>(exception.step),
                        position_text(exception.raise_step).c_str(), exception.thread_id, exception.code,
                        static_cast<unsigned long long>(exception.address));
        }
    }

    void stacks(const trace& recorded)
    {
        std::printf("%-8s %-12s %-18s %-18s %s\n", "thread", "position", "teb", "stack limit", "stack base");
        for (const auto& stack : recorded.thread_stacks())
        {
            std::printf("%-8u %-12llu 0x%016llx 0x%016llx 0x%016llx\n", stack.thread_id, static_cast<unsigned long long>(stack.step),
                        static_cast<unsigned long long>(stack.teb), static_cast<unsigned long long>(stack.stack_limit),
                        static_cast<unsigned long long>(stack.stack_base));
        }
    }

    void regions(const trace& recorded, const uint64_t position)
    {
        std::printf("%-18s %-12s %-18s %-8s %-10s %-10s %s\n", "address", "size", "allocation", "state", "type", "protect", "file");
        for (const auto& region : recorded.memory_regions_at(position))
        {
            const auto name = recorded.memory_region_name(region);
            std::printf("0x%016llx 0x%-10llx 0x%016llx 0x%-6x 0x%-8x 0x%-8x %.*s\n", static_cast<unsigned long long>(region.address),
                        static_cast<unsigned long long>(region.size), static_cast<unsigned long long>(region.allocation_base), region.state,
                        region.type, region.protection, static_cast<int>(name.size()), name.data());
        }
    }

    void branches(trace& recorded, const uint64_t address, const uint64_t size, const bool jumps)
    {
        const std::vector<std::pair<uint64_t, uint64_t>> ranges{{address, size}};
        std::printf("%-18s %-18s %-10s %-12s %s\n", "site", "target", "hits", "first", "kind");
        for (const auto& branch : recorded.indirect_branches(ranges, jumps))
        {
            std::printf("0x%016llx 0x%016llx %-10llu %-12llu %s\n", static_cast<unsigned long long>(branch.site),
                        static_cast<unsigned long long>(branch.target), static_cast<unsigned long long>(branch.hits),
                        static_cast<unsigned long long>(branch.first_step), branch.is_call ? "call" : "jump");
        }
    }
}

int main(const int argc, char** argv)
{
    try
    {
        const std::vector<std::string> args(argv + 1, argv + argc);
        if (args.empty())
        {
            std::fprintf(stderr,
                         "Usage: ttd-inspect TRACE [manifest | images | network | modules | syscalls | threads | "
                         "events FIRST [COUNT] | memory POSITION ADDRESS SIZE | exceptions | stacks | regions POSITION | "
                         "calls-to ADDRESS | branches ADDRESS SIZE [jumps]]\n");
            return 1;
        }
        if (!is_trace_file(args[0]))
        {
            std::fprintf(stderr, "%s is not a Sogen TTD trace\n", args[0].c_str());
            return 1;
        }
        trace recorded(args[0]);
        if (args.size() == 1)
        {
            summary(recorded);
        }
        else if (args[1] == "manifest" && args.size() == 2)
        {
            manifest(recorded);
        }
        else if (args[1] == "images" && args.size() == 2)
        {
            images(recorded);
        }
        else if (args[1] == "network" && args.size() == 2)
        {
            network(recorded);
        }
        else if (args[1] == "modules" && args.size() == 2)
        {
            modules(recorded);
        }
        else if (args[1] == "syscalls" && args.size() == 2)
        {
            syscalls(recorded);
        }
        else if (args[1] == "threads" && args.size() == 2)
        {
            threads(recorded);
        }
        else if (args[1] == "events" && (args.size() == 3 || args.size() == 4))
        {
            events(recorded, parse_number(args[2]), args.size() == 4 ? parse_number(args[3]) : 1);
        }
        else if (args[1] == "memory" && args.size() == 5)
        {
            memory(recorded, parse_number(args[2]), parse_number(args[3]), parse_number(args[4]));
        }
        else if (args[1] == "exceptions" && args.size() == 2)
        {
            exceptions(recorded);
        }
        else if (args[1] == "stacks" && args.size() == 2)
        {
            stacks(recorded);
        }
        else if (args[1] == "regions" && args.size() == 3)
        {
            regions(recorded, parse_number(args[2]));
        }
        else if (args[1] == "calls-to" && args.size() == 3)
        {
            calls_to(recorded, resolve(recorded, args[2]));
        }
        else if (args[1] == "branches" && (args.size() == 4 || args.size() == 5))
        {
            branches(recorded, resolve(recorded, args[2]), parse_number(args[3]), args.size() == 5 && args[4] == "jumps");
        }
        else
        {
            std::fprintf(stderr, "Unknown command\n");
            return 1;
        }
        return 0;
    }
    catch (const std::exception& e)
    {
        std::fprintf(stderr, "ttd-inspect: %s\n", e.what());
        return 1;
    }
}
