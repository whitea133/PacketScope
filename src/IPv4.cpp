#include "IPv4.hpp"
#include "ByteUtils.hpp"

#include <algorithm>
#include <cstddef>

std::optional<IPv4Header> parseIPv4(const Packet& packet)
{
    // Ethernet 帧头长度
    constexpr std::size_t ethernetSize = 14;

    // IPv4 最小首部长度
    constexpr std::size_t minHeader = 20;

    const auto& data = packet.data;

    // 检查捕获长度和以太网协议类型
    if (data.size() < ethernetSize + minHeader ||
        readBE16(data.data() + 12) != 0x0800)
    {
        return std::nullopt;
    }

    // 跳过 Ethernet 帧头，指向 IPv4 首部
    const auto* p = data.data() + ethernetSize;

    IPv4Header ip{};

    // 高 4 位为版本号
    ip.version = p[0] >> 4;

    // 低 4 位为 IHL，单位为 4 字节
    ip.headerLength = static_cast<std::uint8_t>(
        (p[0] & 0x0F) * 4
    );

    // IP 数据报总长度
    ip.totalLength = readBE16(p + 2);

    // 检查 IPv4 首部及数据报长度是否合法
    if (ip.version != 4 ||
        ip.headerLength < minHeader ||
        ip.totalLength < ip.headerLength ||
        ip.totalLength > data.size() - ethernetSize)
    {
        return std::nullopt;
    }

    // 提取标识字段
    ip.identification = readBE16(p + 4);

    // Flags 和 Fragment Offset 共用 16 位
    const auto fragment = readBE16(p + 6);

     // 高 3 位为标志位
    ip.flags = static_cast<std::uint8_t>(fragment >> 13);

    // 低 13 位为分片偏移
    ip.fragmentOffset = fragment & 0x1FFF;

    // 提取 TTL、协议号和首部校验和
    ip.ttl = p[8];
    ip.protocol = p[9];
    ip.checksum = readBE16(p + 10);

    // 提取源 IP 地址
    std::copy_n(p + 12, 4, ip.source.begin());

    // 提取目的 IP 地址
    std::copy_n(p + 16, 4, ip.destination.begin());

    return ip;
}

// 将 IPv4 地址转换为点分十进制字符串
std::string formatIPv4(const IPv4Address& a)
{
    return std::to_string(a[0]) + "." +
            std::to_string(a[1]) + "." +
            std::to_string(a[2]) + "." +
            std::to_string(a[3]);
}