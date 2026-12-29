/**
 * @file ConsolePrinter.hpp
 * @brief 将文件信息、数据包和统计结果排版到终端。
 *
 * 列表和详情共用 PacketRow 的字段格式。统计输出使用调用方传入的
 * 协议汇总和 IP 排名，不重新筛选或累计数据。
 */
#pragma once

#include "PacketRow.hpp"
#include "PacketStatistics.hpp"
#include "PcapReader.hpp"
#include <cstddef>

namespace ConsolePrinter
{
    void showHeader(const PcapReader& reader);
    void showColumns();
    void showRow(const PacketRow& row);
    void showPacket(const ParsedPacket& packet, int precision);
    void showStatistics(const PacketStatistics& statistics, const std::vector<IPStatistics>& ranking,
                        std::size_t fileCount, bool filtered);
}
