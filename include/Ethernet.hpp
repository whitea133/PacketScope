/**
 * @file Ethernet.hpp
 * @brief 解析 Ethernet II 帧头，确定通信双方的 MAC 地址和上层协议类型。
 *
 * parseEthernet 从 Packet 的前 14 字节提取目的地址、源地址和 EtherType。
 * 不足 14 字节时返回空值。PacketParser 依据 EtherType 判断是否继续解析 IPv4。
 * formatMac 将 6 个地址字节转换为冒号分隔的十六进制文本。
 */

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>

#include "Packet.hpp"

// MAC 地址固定占用 6 字节
using MacAddress = std::array<std::uint8_t, 6>;

// Ethernet II 帧头
struct EthernetHeader
{
    MacAddress destination{};    // 目的 MAC 地址
    MacAddress source{};         // 源 MAC 地址
    std::uint16_t etherType{};   // 上层协议类型
};

// 解析以太网帧头
std::optional<EthernetHeader> parseEthernet(const Packet& packet);

// 将 MAC 地址格式化为十六进制字符串
std::string formatMac(const MacAddress& mac);
