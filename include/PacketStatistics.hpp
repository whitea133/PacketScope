/**
 * @file PacketStatistics.hpp
 * @brief 按 IPv4 地址累计当前筛选结果中的发送量和接收量。
 *
 * 每个有效包的原始帧长度分别计入源 IP 的发送量和目的 IP 的接收量。
 * 因此所有 IP 的合计字节数之和是参与统计的帧字节数的两倍。
 * 筛选条件改变时，先清空旧统计，再传入符合新条件的包。
 */
#pragma once

#include "ParsedPacket.hpp"

#include <cstdint>
#include <map>
#include <vector>

// 单个 IP 的统计结果。总量由收发量计算，避免重复维护。
struct IPStatistics
{
    IPv4Address address{};
    std::uint64_t sentPackets{};      // 作为源 IP 的包数
    std::uint64_t receivedPackets{};  // 作为目的 IP 的包数
    std::uint64_t sentBytes{};
    std::uint64_t receivedBytes{};

    std::uint64_t totalBytes() const
    {
        return sentBytes + receivedBytes;
    }
};

class PacketStatistics
{
private:
    // 每个 IP 只保留一条累计记录
    std::map<IPv4Address, IPStatistics> statistics_;

public:
    // 累计一个包，跳过解析失败的记录
    void addPacket(const ParsedPacket& packet);

    // 返回按流量降序排列的副本，不改变内部记录
    std::vector<IPStatistics> getSortedStatistics() const;

    void clear();
};
