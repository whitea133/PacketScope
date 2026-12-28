/**
 * @file CsvExporter.hpp
 * @brief 将当前筛选结果分成数据包、IP 排名和协议统计三张表。
 *
 * open 创建新的输出目录，避免覆盖已有数据。writePacket 逐包写入，
 * 无需另存整份列表。finish 写入两份统计并检查三个文件是否写入成功。
 * 每次导出使用一个对象，由它持有三个文件流。
 */
#pragma once

#include "PacketRow.hpp"
#include "PacketStatistics.hpp"
#include <filesystem>
#include <fstream>

class CsvExporter
{
public:
    // 存在异常或截断记录时追加 status 列。
    bool open(const std::filesystem::path& directory, bool includeStatus);
    void writePacket(const ParsedPacket& packet, const PacketRow& row);
    bool finish(const std::vector<IPStatistics>& ranking,
                std::uint64_t tcpCount, std::uint64_t tcpBytes,
                std::uint64_t udpCount, std::uint64_t udpBytes);

private:
    std::ofstream packets_, ips_, protocols_;
    bool includeStatus_ = false;
};
