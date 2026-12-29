#include "CsvExporter.hpp"
#include <algorithm>
#include "PacketRow.hpp"
#include <iostream>
#include <new>
#include <iomanip>
#include <string>
#include <cstdint>

#include "PcapReader.hpp"
#include "PacketParser.hpp"
#include "PacketFilter.hpp"
#include "PacketStatistics.hpp"
#include <charconv>
#include <string_view>

// 匿名命名空间让这些辅助函数只在当前翻译单元内可见。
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

// 终端使用短横线占位，CSV 保持空字段，避免将未知端口误记为 0。
std::string_view display(std::string_view value)
{
    return value.empty() ? std::string_view("-") : value;
}

// 按原始序号单独查看一条记录，不改变当前筛选条件和统计范围。
void showPacket(const ParsedPacket& p, int precision)
{
    const PacketRow row(p, precision);
    std::cout << "\n===== Packet " << row.number << " =====\n"
              << "Timestamp: " << row.timestamp << '\n'
              << "Original Length: " << row.length << '\n'
              << "Captured Length: " << p.header.capLen << '\n'
              << "Status: " << row.status << '\n'
              << "Source IP: " << display(row.source) << '\n'
              << "Destination IP: " << display(row.destination) << '\n'
              << "Protocol: " << display(row.protocol) << '\n'
              << "Source Port: " << display(row.sourcePort) << '\n'
              << "Destination Port: " << display(row.destinationPort) << '\n';
}
}

int main(int argc, char* argv[])
try
{
    PcapReader reader;
    PacketFilter filter;
    std::optional<std::size_t> packetNumber;
    std::string exportPath;
    std::string filePath = "samples/basic.pcap";
    // argv[0] 是程序名，从 argv[1] 开始读取用户传入的参数。
    int i = 1;
    // 先确认还有参数。首个参数若不以 - 开头，就把它当作文件路径，否则沿用默认路径。
    if (i < argc && argv[i][0] != '-')
        // 先用当前的 i 取出路径，再将 i 加 1，指向下一个参数。
        filePath = argv[i++];

    while (i < argc)
    {
        const std::string_view key = argv[i++];
        if (key == "--help")
        {
            std::cout << usage;
            return 0;
        }
        // 清除到目前为止设置的所有筛选条件，后续仍可添加新条件。
        if (key == "--clear")
        {
            filter = {};
            continue;
        }
        if (i == argc)
        {
            std::cerr << "Missing value: " << key << '\n';
            return 2;
        }
        const std::string_view value = argv[i++];
        if (key == "--packet")
        {
            if (!setOnce(packetNumber, parseNumber<std::size_t>(value)) || *packetNumber == 0)
            {
                std::cerr << "Expected one positive packet number.\n";
                return 2;
            }
        }
        else if (key == "--export" && exportPath.empty() && !value.empty() && value.substr(0, 2) != "--")
            exportPath = value;
        else if (!addOption(filter, key, value))
        {
            std::cerr << "Invalid, missing or duplicate option: " << key << '\n' << usage;
            // 用退出码 2 表示命令行参数错误。
            return 2;
        }
    }

    // 读取 PCAP 文件
    if (!reader.read(filePath))
    {
        std::cerr << reader.getError() << '\n';
        return 1;
    }

    // ==================== 1. 全局文件头 ====================

    const auto& header = reader.getHeader();

    std::cout << "===== Global Header =====\n";

    std::cout << "Magic Number: 0x"
              << std::hex << header.magicNumber
              << std::dec << '\n';

    std::cout << "File byte order: " << (reader.isBigEndian() ? "big-endian" : "little-endian") << '\n';
    std::cout << "Timestamp precision: " << (reader.timestampPrecision() == 9 ? "ns" : "us") << '\n';

    std::cout << "Version: "
              << header.versionMajor << "."
              << header.versionMinor << '\n';

    std::cout << "SnapLen: " << header.snapLen << '\n';

    std::cout << "LinkType: "
              << (header.linkType & 0xFFFFu) << '\n';

    const auto packets = PacketParser::parseAll(reader.getPackets());
    const int precision = reader.timestampPrecision();
    if (packets.empty())
        std::cout << "No packets in this capture.\n";
    if (packetNumber && *packetNumber > packets.size())
    {
        std::cerr << "Packet number out of range.\n";
        return 2;
    }

    CsvExporter csv;
    if (!exportPath.empty())
    {
        // 写表头前检查筛选结果，确定是否需要 status 列。
        const bool includeStatus = std::any_of(packets.begin(), packets.end(),
            [&filter](const ParsedPacket& p) {
                return filter.matches(p) && (!p.isValid() || p.header.capLen < p.header.len);
            });
        if (!csv.open(exportPath, includeStatus))
        {
            std::cerr << "Cannot create export. Choose a new writable directory: "
                      << exportPath << '\n';
            return 1;
        }
    }

    std::uint64_t tcpCount = 0, udpCount = 0;
    std::uint64_t tcpBytes = 0, udpBytes = 0;
    PacketStatistics statistics;

    std::cout << "\n===== Packets =====\n" << std::left
              << std::setw(7) << "No." << std::setw(22) << "Timestamp"
              << std::setw(17) << "Source" << std::setw(17) << "Destination"
              << std::setw(9) << "SrcPort" << std::setw(9) << "DstPort"
              << std::setw(10) << "Protocol" << std::setw(12) << "Length" << "Status\n";

    for (const auto& packet : packets)
    {
        if (!filter.matches(packet))
            continue;

        // 先筛选再统计，确保流量只来自当前列表中解析成功的包
        statistics.addPacket(packet);

        const PacketRow row(packet, precision);
        if (!exportPath.empty())
            csv.writePacket(packet, row);

        std::cout << std::setw(7) << row.number << std::setw(22) << row.timestamp
                  << std::setw(17) << display(row.source) << std::setw(17) << display(row.destination)
                  << std::setw(9) << display(row.sourcePort) << std::setw(9) << display(row.destinationPort)
                  << std::setw(10) << display(row.protocol) << std::setw(12) << row.length
                  << row.status << '\n';

        // 异常包保留在列表中，但不参与协议统计。
        if (!packet.isValid())
            continue;
        if (packet.isTCP())
        {
            ++tcpCount;
            tcpBytes += packet.header.len;
        }
        else if (packet.isUDP())
        {
            ++udpCount;
            udpBytes += packet.header.len;
        }
    }

    // 解析器为每条记录保留一个位置，原始序号从 1 开始。
    if (packetNumber)
        showPacket(packets[*packetNumber - 1], precision);

    if (!filter.empty())
        std::cout << "\nMatched Packets: " << tcpCount + udpCount << '\n';

    std::cout << "\n===== Statistics =====\n"
              << (filter.empty() ? "Total Packets: " : "File Packets: ") << packets.size() << '\n'
              << "Parsed Packets: " << tcpCount + udpCount << '\n'
              << "TCP Packets: " << tcpCount << '\n'
              << "TCP Bytes: " << tcpBytes << '\n'
              << "UDP Packets: " << udpCount << '\n'
              << "UDP Bytes: " << udpBytes << '\n'
              << "Total Bytes: " << tcpBytes + udpBytes << '\n';

    // 按总流量降序展示各 IP 的收发字节数
    const auto ipStatistics = statistics.getSortedStatistics();
    std::cout << "\n===== IP Statistics =====\n" << std::left
              << std::setw(18) << "IP Address"
              << std::setw(15) << "Sent Packets"
              << std::setw(18) << "Received Packets"
              << std::setw(15) << "Sent Bytes"
              << std::setw(18) << "Received Bytes"
              << "Total Bytes\n";

    for (const auto& stats : ipStatistics)
    {
        std::cout << std::setw(18) << formatIPv4(stats.address)
                  << std::setw(15) << stats.sentPackets
                  << std::setw(18) << stats.receivedPackets
                  << std::setw(15) << stats.sentBytes
                  << std::setw(18) << stats.receivedBytes
                  << stats.totalBytes() << '\n';
    }

    if (!exportPath.empty())
    {
        if (!csv.finish(ipStatistics, tcpCount, tcpBytes, udpCount, udpBytes))
        {
            std::cerr << "CSV write failed. Output may be incomplete.\n";
            return 1;
        }
        std::cout << "Exported packets.csv, ip_stats.csv and protocol_stats.csv to "
                  << exportPath << '\n';
    }
    return 0;
}
catch (const std::bad_alloc&)
{
    // 解析结果和统计表也可能在文件读取完成后申请内存。
    std::cerr << "Insufficient memory while processing capture.\n";
    return 1;
}
