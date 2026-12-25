#pragma once

#include <cstdint>
#include <vector>

#include "PcapHeader.hpp"

// 单个数据包
struct Packet
{
    std::uint64_t number{}; // 原始数据包序号
    PcapPacketHeader header{}; // 数据包记录头
    std::vector<std::uint8_t> data;  // 原始数据

    // 判断数据包是否被截断捕获
    bool isTruncated() const
    {
        return header.capLen < header.len;
    }
};

