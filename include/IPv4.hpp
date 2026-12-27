/**
 * @file IPv4.hpp
 * @brief IPv4 首部字段与解析接口
 */


#pragma once

#include "Packet.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <string>

// IPv4 地址固定占用 4 字节
using IPv4Address = std::array<std::uint8_t, 4>;

// IPv4 首部解析结果
struct IPv4Header
{
    std::uint8_t version{};          // IP 版本
    std::uint8_t headerLength{};     // 首部长度，单位为字节
    std::uint16_t totalLength{};     // IP 数据报总长度
    std::uint16_t identification{};  // 标识
    std::uint8_t flags{};            // 标志位
    std::uint16_t fragmentOffset{};  // 分片偏移，单位为 8 字节
    std::uint8_t ttl{};              // 生存时间
    std::uint8_t protocol{};         // 上层协议
    std::uint16_t checksum{};        // 首部校验和
    IPv4Address source{};            // 源 IP
    IPv4Address destination{};       // 目的 IP

    // 判断是否为分片数据包
    bool isFragmented() const
    {
        return (flags & 1u) != 0 || fragmentOffset != 0;
    }
};

// 解析不含 VLAN 的 Ethernet II 帧中的 IPv4 数据报
std::optional<IPv4Header> parseIPv4(const Packet& packet);

// 格式化 IPv4 地址
std::string formatIPv4(const IPv4Address& address);