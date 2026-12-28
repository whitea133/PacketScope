// ByteUtils.hpp 用于统一管理网络字节序读取操作，避免后续 IPv4、TCP、UDP 模块重复编写位移代码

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