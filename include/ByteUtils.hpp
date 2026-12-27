// ByteUtils.hpp 用于统一管理网络字节序读取操作，避免后续 IPv4、TCP、UDP 模块重复编写位移代码

#pragma once

#include <cstdint>

// 调用前确保从 p 开始至少有两个可读字节
inline std::uint16_t readBE16(const std::uint8_t* p)
{
    return static_cast<std::uint16_t>(
    (p[0] << 8) | p[1]
    );
}