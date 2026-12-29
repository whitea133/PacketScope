// 命令行入口：读取抓包文件，按筛选条件展示、统计并导出。
#include "CommandLine.hpp"
#include "ConsolePrinter.hpp"
#include "CsvExporter.hpp"
#include "PacketParser.hpp"
#include "PacketStatistics.hpp"
#include "PcapReader.hpp"

#include <algorithm>
#include <iostream>
#include <new>

int main(int argc, char* argv[])
try
{
    CommandLine::Options options;
    const auto result = CommandLine::parse(argc, argv, options);
    if (result != CommandLine::Result::Run)
        return result == CommandLine::Result::Help ? 0 : 2;

    const auto& filter = options.filter;
    const auto& packetNumber = options.packetNumber;
    const auto& exportPath = options.exportPath;
    PcapReader reader;
    if (!reader.read(options.filePath))
    {
        std::cerr << reader.getError() << '\n';
        return 1;
    }

    ConsolePrinter::showHeader(reader);
    const auto packets = PacketParser::parseAll(reader.getPackets());
    const int precision = reader.timestampPrecision();
    if (packets.empty())
        std::cout << "No packets in this capture.\n";
    if (packetNumber && *packetNumber > packets.size())
    {
        std::cerr << "Packet number out of range.\n";
        return 2;
    }

    CsvExporter csv;
    if (!exportPath.empty())
    {
        // 写表头前检查筛选结果，确定是否需要 status 列。
        const bool includeStatus = std::any_of(packets.begin(), packets.end(),
            [&filter](const ParsedPacket& p) {
                return filter.matches(p) && (!p.isValid() || p.header.capLen < p.header.len);
            });
        if (!csv.open(exportPath, includeStatus))
        {
            std::cerr << "Cannot create export. Choose a new writable directory: "
                      << exportPath << '\n';
            return 1;
        }
    }

    PacketStatistics statistics;
    ConsolePrinter::showColumns();
    for (const auto& packet : packets)
    {
        if (!filter.matches(packet))
            continue;

        // 先筛选再统计，确保流量只来自当前列表中解析成功的包
        statistics.addPacket(packet);

        const PacketRow row(packet, precision);
        if (!exportPath.empty())
            csv.writePacket(packet, row);

        ConsolePrinter::showRow(row);
    }

    // 单包查询按原始包号定位，不改变筛选和统计范围。
    if (packetNumber)
        ConsolePrinter::showPacket(packets[*packetNumber - 1], precision);

    // 排名只生成一次，终端和 CSV 共用同一份结果。
    const auto ranking = statistics.getSortedStatistics();
    ConsolePrinter::showStatistics(statistics, ranking, packets.size(), !filter.empty());

    if (!exportPath.empty())
    {
        if (!csv.finish(statistics, ranking))
        {
            std::cerr << "CSV write failed. Output may be incomplete.\n";
            return 1;
        }
        std::cout << "Exported packets.csv, ip_stats.csv and protocol_stats.csv to "
                  << exportPath << '\n';
    }
    return 0;
}
catch (const std::bad_alloc&)
{
    // 解析结果和统计表也可能在文件读取完成后申请内存。
    std::cerr << "Insufficient memory while processing capture.\n";
    return 1;
}
