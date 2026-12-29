/**
 * @file ByteUtils.hpp
 * @brief 提供 PCAP 头部整数的字节交换和网络协议字段的大端读取函数。
 * swap16 和 swap32 仅用于文件字节序与本机不一致的情况。
 *
 * 例如，readBE16 将以太网帧中的 0x08、0x00 两个字节组合为 0x0800。
 * readBE16 和 readBE32 只接收起始指针，调用方须先确认至少有 2 或 4 个可读字节。
 */

#pragma once

#include <cstdint>

// 按大端序读取 16 位无符号整数
inline std::uint16_t readBE16(const std::uint8_t* p)
{
    return static_cast<std::uint16_t>(
        (p[0] << 8) | p[1]
    );
}

// 按大端序读取 32 位无符号整数
inline std::uint32_t readBE32(const std::uint8_t* p)
{
    return (static_cast<std::uint32_t>(readBE16(p)) << 16)
        | readBE16(p + 2);
}

// 交换两个字节，例如 0x1234 转为 0x3412。
constexpr std::uint16_t swap16(std::uint16_t value)
{
    return static_cast<std::uint16_t>((value >> 8) | (value << 8));
}

// 分别反转两个 16 位半字，再交换它们的位置。
// 例如 0x12345678 拆为 low = 0x5678 和 high = 0x1234。
// 交换后拼接为 (0x7856 << 16) | 0x3412 = 0x78563412。
constexpr std::uint32_t swap32(std::uint32_t value)
{
    const auto low = static_cast<std::uint16_t>(value);
    const auto high = static_cast<std::uint16_t>(value >> 16);
    return (static_cast<std::uint32_t>(swap16(low)) << 16) | swap16(high);
}
