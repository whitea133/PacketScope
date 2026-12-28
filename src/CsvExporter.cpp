#include "CsvExporter.hpp"
#include "PacketParser.hpp"
#include <array>

namespace
{
    // 固定列数，未使用的字段保持为空。含逗号、换行或双引号的字段按 CSV 规则转义。
    using Row = std::array<std::string, 18>;
    void writeRow(std::ostream& out, const Row& row)
    {
        for (std::size_t i = 0; i < row.size(); ++i)
        {
            if (i) out << ',';
            const auto& field = row[i];
            if (field.find_first_of(",\"\r\n") == std::string::npos)
            {
                out << field;
                continue;
            }
            out << '"';
            for (char c : field)
            {
                if (c == '"') out << '"';
                out << c;
            }
            out << '"';
        }
        out << '\n';
    }
}

void CsvExporter::writeHeader(std::ostream& out)
{
    writeRow(out, {"type","packet","timestamp","src_ip","dst_ip","src_port","dst_port",
                   "protocol","frame_len","status","packets","bytes","ip","sent_packets",
                   "received_packets","sent_bytes","received_bytes","total_bytes"});
}

void CsvExporter::writePacket(std::ostream& out, const ParsedPacket& p, const std::string& timestamp)
{
    Row row{"packet", std::to_string(p.number), timestamp};
    row[8] = std::to_string(p.header.len);
    row[9] = PacketParser::statusText(p.status);
    if (p.ipv4)
    {
        row[3] = formatIPv4(p.ipv4->source);
        row[4] = formatIPv4(p.ipv4->destination);
    }
    const auto setPorts = [&row](const auto& header, const char* protocol)
    {
        row[5] = std::to_string(header.sourcePort);
        row[6] = std::to_string(header.destinationPort);
        row[7] = protocol;
    };
    if (p.isTCP()) setPorts(std::get<TCPHeader>(p.transport), "TCP");
    if (p.isUDP()) setPorts(std::get<UDPHeader>(p.transport), "UDP");
    if (p.isValid() && p.header.capLen < p.header.len)
        row[9] = "Truncated";
    writeRow(out, row);
}

void CsvExporter::writeSummary(std::ostream& out, const std::string& protocol,
                               std::uint64_t packets, std::uint64_t bytes)
{
    Row row{"summary"};
    row[7] = protocol;
    row[10] = std::to_string(packets);
    row[11] = std::to_string(bytes);
    writeRow(out, row);
}

void CsvExporter::writeIP(std::ostream& out, const IPStatistics& stats)
{
    Row row{"ip"};
    row[12] = formatIPv4(stats.address);
    row[13] = std::to_string(stats.sentPackets);
    row[14] = std::to_string(stats.receivedPackets);
    row[15] = std::to_string(stats.sentBytes);
    row[16] = std::to_string(stats.receivedBytes);
    row[17] = std::to_string(stats.totalBytes());
    writeRow(out, row);
}
