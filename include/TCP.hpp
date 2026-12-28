/**
 * @file TCP.hpp
 * @brief 解析未分片 IPv4 数据报中的 TCP 首部，提供端口、序列号和连接控制信息。
 *
 * parseTCP 使用同一个包的 IPv4 首部定位 TCP 段，根据 Data Offset 计算首部长度。
 * 首部过短或超出 IPv4 载荷范围时返回空值。formatTCPFlags 将标志位转成 SYN、ACK 等文本。
 */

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