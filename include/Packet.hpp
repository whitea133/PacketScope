/**
 * @file Packet.hpp
 * @brief 保存从 PCAP 文件读出的一条原始记录，是各层解析函数的输入。
 *
 * number 保留文件中的原始包号，header 保存时间戳和长度。
 * data 从以太网帧头开始，不含 PCAP 记录头。访问字节时以 data.size() 为界。
 * isTruncated() 判断抓包时是否只保存了原始帧的一部分。
 */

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

