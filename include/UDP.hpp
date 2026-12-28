/**
 * @file UDP.hpp
 * @brief 解析未分片 IPv4 数据报中的 UDP 首部，提取两端端口、长度和校验和。
 *
 * parseUDP 根据同一个包的 IPv4 首部定位 UDP 数据报。length 包含 8 字节的 UDP 首部和载荷，
 * 不含 IPv4 首部和以太网填充。长度小于 8 或超过 IPv4 载荷范围时返回空值。
 */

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