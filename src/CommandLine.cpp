#include "CommandLine.hpp"

#include <charconv>
#include <iostream>
#include <string_view>

namespace
{
// 仅凭字符串无法推导出 T，调用时需要指定目标整数类型。
// 要求整个字符串都是十进制数字，并检查目标类型的范围
template<typename T>
std::optional<T> parseNumber(std::string_view text)
{
    T value{};
    // from_chars 读取区间 [data(), end)，end 指向最后一个字符的下一位置。
    const auto end = text.data() + text.size();
    const auto result = std::from_chars(text.data(), end, value);
    // ec 检查转换错误和越界，ptr 检查剩余字符，避免把 443abc 当作 443。
    if (result.ec != std::errc{} || result.ptr != end)
        return std::nullopt;
    return value;
}

// 将点分十进制地址拆成四个字节，任一段无效就返回空值。
std::optional<IPv4Address> parseAddress(std::string_view text)
{
    IPv4Address address{};
    for (std::size_t i = 0; i < address.size(); ++i)
    {
        const auto dot = text.find('.');
        const bool last = i + 1 == address.size();
        // 找不到点时 dot 等于 npos。只有最后一段应该满足这个条件。
        if ((dot == text.npos) != last)
            return std::nullopt;
        // 最后一段的 dot 为 npos，substr 会取到末尾。uint8_t 将数值限制在 0~255。
        const auto octet = parseNumber<std::uint8_t>(text.substr(0, dot));
        if (!octet)
            return std::nullopt;
        // 已确认 octet 有值，用 * 取出其中的字节。数值 0 也是有效值。
        address[i] = *octet;
        if (!last)
            // 跳过已处理的数字和点，只移动视图，不修改原字符串。
            text.remove_prefix(dot + 1);
    }
    return address;
}

// 每个条件只设置一次。field 按引用传入，赋值会更新调用方的筛选字段。
template<typename T>
bool setOnce(std::optional<T>& field, std::optional<T> value)
{
    // field 有值表示重复设置，value 为空表示参数解析失败。
    if (field || !value)
        return false;
    field = value;
    return true;
}

// 处理一对命令行参数，例如 --port 443。成功时更新 filter。
bool addOption(PacketFilter& filter, std::string_view key, std::string_view value)
{
    // filter.ip 和 parseAddress 的结果都是 optional<IPv4Address>，因此 T 推导为 IPv4Address。
    if (key == "--ip")       return setOnce(filter.ip, parseAddress(value));
    if (key == "--src-ip")   return setOnce(filter.sourceIP, parseAddress(value));
    if (key == "--dst-ip")   return setOnce(filter.destinationIP, parseAddress(value));
    // 端口使用无符号 16 位整数，允许范围为 0~65535。
    if (key == "--port")     return setOnce(filter.port, parseNumber<std::uint16_t>(value));
    if (key == "--src-port") return setOnce(filter.sourcePort, parseNumber<std::uint16_t>(value));
    if (key == "--dst-port") return setOnce(filter.destinationPort, parseNumber<std::uint16_t>(value));
    // 执行到这里时，只接受尚未设置过的协议选项。
    if (key != "--protocol" || filter.protocol)
        return false;
    if (value == "TCP" || value == "tcp")
        filter.protocol = TransportProtocol::TCP;
    else if (value == "UDP" || value == "udp")
        filter.protocol = TransportProtocol::UDP;
    else
        return false;
    return true;
}

constexpr auto usage =
    "Usage: PacketScope [file.pcap] [--protocol TCP|UDP] [--ip IP] [--port N]\n"
    "       [--src-ip IP] [--dst-ip IP] [--src-port N] [--dst-port N]\n"
    "       [--clear] [--packet N] [--export new-directory]\n"
    "Exports packets.csv, ip_stats.csv and protocol_stats.csv into a new directory.\n";
}

CommandLine::Result CommandLine::parse(int argc, char* argv[], Options& options)
{
    options = {};
    // argv[0] 是程序名，从 argv[1] 开始读取用户传入的参数。
    int i = 1;
    // 先确认还有参数。首个参数若不以 - 开头，就把它当作文件路径，否则沿用默认路径。
    if (i < argc && argv[i][0] != '-')
        // 先用当前的 i 取出路径，再将 i 加 1，指向下一个参数。
        options.filePath = argv[i++];

    while (i < argc)
    {
        const std::string_view key = argv[i++];
        if (key == "--help")
        {
            std::cout << usage;
            return Result::Help;
        }
        // 清除到目前为止设置的所有筛选条件，后续仍可添加新条件。
        if (key == "--clear")
        {
            options.filter = {};
            continue;
        }
        if (i == argc)
        {
            std::cerr << "Missing value: " << key << '\n';
            return Result::Error;
        }
        const std::string_view value = argv[i++];
        if (key == "--packet")
        {
            if (!setOnce(options.packetNumber, parseNumber<std::size_t>(value)) || *options.packetNumber == 0)
            {
                std::cerr << "Expected one positive packet number.\n";
                return Result::Error;
            }
        }
        else if (key == "--export" && options.exportPath.empty() &&
                 !value.empty() && value.substr(0, 2) != "--")
            options.exportPath = value;
        else if (!addOption(options.filter, key, value))
        {
            std::cerr << "Invalid, missing or duplicate option: " << key << '\n' << usage;
            return Result::Error;
        }
    }

    return Result::Run;
}
