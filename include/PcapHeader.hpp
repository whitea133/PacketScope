/**
 * @file PcapHeader.hpp
 * @brief 定义经典 PCAP 文件中两种头部的二进制布局。
 *
 * 文件开头只有一个 24 字节的全局头，记录版本、捕获上限和链路类型。
 * 每帧前另有 16 字节的记录头，保存时间戳和长度。读取帧数据用 capLen，
 * 统计原始帧字节数用 len。捕获被截断时，capLen 小于 len。
 */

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