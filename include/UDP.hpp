// UDP 首部结构定义与解析接口
#pragma once

#include <cstdint>
#include <optional>

#include "IPv4.hpp"

// UDP 首部解析结果
struct UDPHeader
{
    std::uint16_t sourcePort{};       // 源端口
    std::uint16_t destinationPort{};  // 目的端口
    std::uint16_t length{};           // UDP 总长度，包含首部
    std::uint16_t checksum{};         // 校验和
};

// 解析 UDP 首部
std::optional<UDPHeader> parseUDP(
    const Packet& packet,
    const IPv4Header& ip
);