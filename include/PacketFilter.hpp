/**
 * @file PacketFilter.hpp
 * @brief 保存筛选条件，并通过 matches() 判断一条 ParsedPacket 是否应当显示。
 *
 * ip 和 port 各自匹配通信任一端。需要区分方向时，使用源或目的地址、端口字段。
 * 所有已设置的条件必须同时满足。例如指定 IP 和 TCP 后，只显示该 IP 发送或接收的 TCP 包。
 * 没有条件时保留全部记录，包括解析失败的包。启用筛选后只匹配成功解析的 TCP 或 UDP 包。
 */

#pragma once

#include "ParsedPacket.hpp"
#include <optional>
#include <cstdint>

enum class TransportProtocol { TCP, UDP };

// 未设置的条件不限制结果，已设置的条件必须同时满足
struct PacketFilter
{
    std::optional<IPv4Address> ip, sourceIP, destinationIP;
    std::optional<std::uint16_t> port, sourcePort, destinationPort;
    std::optional<TransportProtocol> protocol;

    bool empty() const;
    bool matches(const ParsedPacket& packet) const;
};
