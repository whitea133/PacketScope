#pragma once

#include <cstdint>

// PCAP 全局文件头，共 24 字节
struct PcapGlobalHeader
{
    std::uint32_t magicNumber; // 魔数，用于判断文件格式及字节序
    std::uint16_t versionMajor; // 主版本号
    std::uint16_t versionMinor; // 次版本号
    std::uint32_t reserved1; // 保留字段
    std::uint32_t reserved2; // 保留字段
    std::uint32_t snapLen; // 单个数据包最大捕获长度
    std::uint32_t linkType; // 链路层类型及附加信息
};

// PCAP 数据包记录头，共 16 字节
struct PcapPacketHeader
{
    std::uint32_t tsSec;  // 时间戳：秒
    std::uint32_t tsFraction; // 时间戳：微秒或纳秒部分
    std::uint32_t capLen; // 实际捕获长度
    std::uint32_t len;  // 原始数据包长度
};

// 在编译阶段检查结构体大小
static_assert(sizeof(PcapGlobalHeader) == 24);
static_assert(sizeof(PcapPacketHeader) == 16); 