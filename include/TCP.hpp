//  TCP 首部结构定义与解析接口
#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include "IPv4.hpp"

// TCP 首部解析结果
struct TCPHeader
{
    std::uint16_t sourcePort{};       // 源端口
    std::uint16_t destinationPort{};  // 目的端口
    std::uint32_t sequence{};         // 序列号
    std::uint32_t acknowledgment{};   // 确认号
    std::uint8_t headerLength{};      // 首部长度，单位为字节
    std::uint8_t flags{};             // TCP 标志位
    std::uint16_t window{};           // 窗口大小
    std::uint16_t checksum{};         // 校验和
    std::uint16_t urgentPointer{};    // 紧急指针
};

// 解析 TCP 首部
std::optional<TCPHeader> parseTCP(
    const Packet& packet,
    const IPv4Header& ip
);

// 将 TCP 标志位转换为字符串
std::string formatTCPFlags(std::uint8_t flags);