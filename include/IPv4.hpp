/**
 * @file IPv4.hpp
 * @brief 从不含 VLAN 标签的 Ethernet II 帧中解析 IPv4 数据报。
 *
 * parseIPv4 检查版本、首部长度和总长度，提取地址、协议号及分片信息。
 * headerLength 以字节计，供 TCP 和 UDP 解析器定位首部。遇到分片时，
 * PacketParser 通过 isFragmented() 判断并跳过传输层解析。formatIPv4 用于显示点分十进制地址。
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