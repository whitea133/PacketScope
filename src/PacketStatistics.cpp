/**
 * @file PacketStatistics.cpp
 * @brief 实现按 IP 累计原始帧字节数和排序的逻辑。
 */
#include "PacketStatistics.hpp"

#include <algorithm>

void PacketStatistics::addPacket(const ParsedPacket& packet)
{
    if (!packet.isValid() || !packet.ipv4)
        return;

    const auto& ip = *packet.ipv4;
    // len 是原始帧长度，capLen 只表示实际保存的字节数
    const auto bytes = packet.header.len;

    // 下标访问会为新地址创建记录。使用引用，直接更新 map 内的对象。
    auto& source = statistics_[ip.source];
    ++source.sentPackets;
    source.sentBytes += bytes;

    auto& destination = statistics_[ip.destination];
    ++destination.receivedPackets;
    destination.receivedBytes += bytes;
}

std::vector<IPStatistics> PacketStatistics::getSortedStatistics() const
{
    std::vector<IPStatistics> result;
    result.reserve(statistics_.size());

    // 结构化绑定分别取出地址和统计值，导出时将 map 的键填入结果。
    for (const auto& [address, stats] : statistics_)
    {
        result.push_back(stats);
        result.back().address = address;
    }

    // 比较只依赖两个参数，无需捕获外部变量。流量相同时按 IP 升序排列。
    std::sort(result.begin(), result.end(),
        [](const IPStatistics& a, const IPStatistics& b)
        {
            if (a.totalBytes() == b.totalBytes())
                return a.address < b.address;
            return a.totalBytes() > b.totalBytes();
        });

    return result;
}

void PacketStatistics::clear()
{
    statistics_.clear();
}
