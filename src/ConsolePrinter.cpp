#include "ConsolePrinter.hpp"

#include <iomanip>
#include <iostream>
#include <string_view>

namespace
{
// 终端使用短横线占位，CSV 保持空字段，避免将未知端口误记为 0。
std::string_view display(std::string_view value)
{
    return value.empty() ? std::string_view("-") : value;
}
}

void ConsolePrinter::showHeader(const PcapReader& reader)
{
    const auto& header = reader.getHeader();

    std::cout << "===== Global Header =====\n";

    std::cout << "Magic Number: 0x"
              << std::hex << header.magicNumber
              << std::dec << '\n';

    std::cout << "File byte order: " << (reader.isBigEndian() ? "big-endian" : "little-endian") << '\n';
    std::cout << "Timestamp precision: " << (reader.timestampPrecision() == 9 ? "ns" : "us") << '\n';

    std::cout << "Version: "
              << header.versionMajor << "."
              << header.versionMinor << '\n';

    std::cout << "SnapLen: " << header.snapLen << '\n';

    std::cout << "LinkType: "
              << (header.linkType & 0xFFFFu) << '\n';
}

void ConsolePrinter::showColumns()
{
    std::cout << "\n===== Packets =====\n" << std::left
              << std::setw(7) << "No." << std::setw(22) << "Timestamp"
              << std::setw(17) << "Source" << std::setw(17) << "Destination"
              << std::setw(9) << "SrcPort" << std::setw(9) << "DstPort"
              << std::setw(10) << "Protocol" << std::setw(12) << "Length" << "Status\n";
}

void ConsolePrinter::showRow(const PacketRow& row)
{
    std::cout << std::setw(7) << row.number << std::setw(22) << row.timestamp
              << std::setw(17) << display(row.source) << std::setw(17) << display(row.destination)
              << std::setw(9) << display(row.sourcePort) << std::setw(9) << display(row.destinationPort)
              << std::setw(10) << display(row.protocol) << std::setw(12) << row.length
              << row.status << '\n';
}

// 按原始序号单独查看一条记录，不改变当前筛选条件和统计范围。
void ConsolePrinter::showPacket(const ParsedPacket& p, int precision)
{
    const PacketRow row(p, precision);
    std::cout << "\n===== Packet " << row.number << " =====\n"
              << "Timestamp: " << row.timestamp << '\n'
              << "Original Length: " << row.length << '\n'
              << "Captured Length: " << p.header.capLen << '\n'
              << "Status: " << row.status << '\n'
              << "Source IP: " << display(row.source) << '\n'
              << "Destination IP: " << display(row.destination) << '\n'
              << "Protocol: " << display(row.protocol) << '\n'
              << "Source Port: " << display(row.sourcePort) << '\n'
              << "Destination Port: " << display(row.destinationPort) << '\n';
}

void ConsolePrinter::showStatistics(const PacketStatistics& statistics,
                                    const std::vector<IPStatistics>& ranking,
                                    std::size_t fileCount, bool filtered)
{
    if (filtered)
        std::cout << "\nMatched Packets: " << statistics.totalPackets() << '\n';

    std::cout << "\n===== Statistics =====\n"
              << (!filtered ? "Total Packets: " : "File Packets: ") << fileCount << '\n'
              << "Parsed Packets: " << statistics.totalPackets() << '\n'
              << "TCP Packets: " << statistics.tcp().packets << '\n'
              << "TCP Bytes: " << statistics.tcp().bytes << '\n'
              << "UDP Packets: " << statistics.udp().packets << '\n'
              << "UDP Bytes: " << statistics.udp().bytes << '\n'
              << "Total Bytes: " << statistics.totalBytes() << '\n';

    // 按总流量降序展示各 IP 的收发字节数
    std::cout << "\n===== IP Statistics =====\n" << std::left
              << std::setw(18) << "IP Address"
              << std::setw(15) << "Sent Packets"
              << std::setw(18) << "Received Packets"
              << std::setw(15) << "Sent Bytes"
              << std::setw(18) << "Received Bytes"
              << "Total Bytes\n";

    for (const auto& stats : ranking)
    {
        std::cout << std::setw(18) << formatIPv4(stats.address)
                  << std::setw(15) << stats.sentPackets
                  << std::setw(18) << stats.receivedPackets
                  << std::setw(15) << stats.sentBytes
                  << std::setw(18) << stats.receivedBytes
                  << stats.totalBytes() << '\n';
    }
}
