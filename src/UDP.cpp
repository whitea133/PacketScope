/**
 * @file UDP.cpp
 * @brief 解析无 VLAN 的 IPv4 帧中的 UDP 首部
 */
#include "UDP.hpp"
#include "ByteUtils.hpp"

#include <cstddef>

std::optional<UDPHeader> parseUDP(const Packet& packet, const IPv4Header& ip)
{
    constexpr std::size_t ethernetSize = 14;
    constexpr int headerSize = 8;

    // 先确认捕获数据完整，且 IP 载荷足以容纳 UDP 首部
    if (ip.protocol != 17 || ip.isFragmented() || ip.headerLength < 20 ||
        ip.totalLength < ip.headerLength + headerSize ||
        packet.data.size() < ethernetSize + ip.totalLength)
    {
        return std::nullopt;
    }

    const auto* p = packet.data.data() + ethernetSize + ip.headerLength;
    UDPHeader udp{};
    udp.length = readBE16(p + 4);

    // UDP 长度包含首部，不能把以太网填充算进来
    if (udp.length < headerSize || udp.length > ip.totalLength - ip.headerLength)
    {
        return std::nullopt;
    }

    udp.sourcePort = readBE16(p);
    udp.destinationPort = readBE16(p + 2);
    udp.checksum = readBE16(p + 6);
    return udp;
}
