/**
 * @file CsvExporter.hpp
 * @brief 将当前列表、协议汇总和 IP 排名写入同一份 CSV。
 *
 * 首列 type 区分 packet、summary、ip。调用方先筛选，再把同一批
 * 数据传给控制台和导出器。只依赖标准输出流，不需要窗口或表格控件。
 */
#pragma once

#include <ostream>
#include <string>
#include "PacketStatistics.hpp"

namespace CsvExporter
{
    void writeHeader(std::ostream& out);
    void writePacket(std::ostream& out, const ParsedPacket& packet, const std::string& timestamp);
    void writeSummary(std::ostream& out, const std::string& protocol,
                      std::uint64_t packets, std::uint64_t bytes);
    void writeIP(std::ostream& out, const IPStatistics& stats);
}
