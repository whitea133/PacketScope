/**
 * @file ByteUtils.hpp
 * @brief 将网络协议中的大端字节序列读成可直接计算的无符号整数。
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