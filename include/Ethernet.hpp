// 以太网帧头结构定义与解析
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
