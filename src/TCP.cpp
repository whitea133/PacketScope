#include "TCP.hpp"
#include "ByteUtils.hpp"

#include <cstddef>

// 解析 TCP 首部
std::optional<TCPHeader> parseTCP(const Packet& packet, const IPv4Header& ip)
{
    // Ethernet 首部长度
    constexpr std::size_t ethernetSize = 14;

    // TCP 最小首部长度
    constexpr int minHeader = 20;

    // 检查协议类型、分片状态和数据长度
    if (ip.protocol != 6 ||
        ip.isFragmented() ||
        ip.headerLength < 20 ||
        ip.totalLength < ip.headerLength + minHeader ||
        packet.data.size() < ethernetSize + ip.totalLength)
    {
        return std::nullopt;
    }

    // 跳过 Ethernet 首部和 IPv4 首部
    const auto* p = packet.data.data()
                + ethernetSize
                + ip.headerLength;

    TCPHeader tcp{};

    // Data Offset 位于偏移量 12 的高四位
    // 单位为 4 字节
    tcp.headerLength = static_cast<std::uint8_t>(
        (p[12] >> 4) * 4
    );

    // 检查 TCP 首部长度是否合法
    if (tcp.headerLength < minHeader ||
        tcp.headerLength > ip.totalLength - ip.headerLength)
    {
        return std::nullopt;
    }

    // 提取源端口和目的端口
    tcp.sourcePort = readBE16(p);
    tcp.destinationPort = readBE16(p + 2);

    // 提取序列号与确认号
    tcp.sequence = readBE32(p + 4);
    tcp.acknowledgment = readBE32(p + 8);

    // 提取标志位
    tcp.flags = p[13];

    // 提取窗口大小、校验和以及紧急指针
    tcp.window = readBE16(p + 14);
    tcp.checksum = readBE16(p + 16);
    tcp.urgentPointer = readBE16(p + 18);

    return tcp;
}

// 将 TCP 标志位转换为可读字符串
std::string formatTCPFlags(std::uint8_t flags)
{
    // 按照标志位从低位到高位排列
    constexpr const char* names[] = {
        "FIN", "SYN", "RST", "PSH",
        "ACK", "URG", "ECE", "CWR"
    };

    std::string result;

    // 逐位检查标志位
    for (unsigned i = 0; i < 8; ++i)
    {
        if (flags & (1u << i))
        {
            if (!result.empty())
            {
                result += ", ";
            }

            result += names[i];
        }
    }

    return result.empty() ? "None" : result;
}