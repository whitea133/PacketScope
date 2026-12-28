#include "PacketRow.hpp"
#include "PacketParser.hpp"
#include <iomanip>
#include <sstream>

PacketRow::PacketRow(const ParsedPacket& packet, int precision)
{
    number = std::to_string(packet.number);
    length = std::to_string(packet.header.len);
    std::ostringstream time;
    time << packet.header.tsSec << '.' << std::setfill('0')
         << std::setw(precision) << packet.header.tsFraction;
    timestamp = time.str();

    status = PacketParser::statusText(packet.status);
    if (packet.isValid() && packet.header.capLen < packet.header.len)
        status = "Truncated";

    // 即使传输层解析失败，也保留成功解析的 IP 地址。
    if (packet.ipv4)
    {
        source = formatIPv4(packet.ipv4->source);
        destination = formatIPv4(packet.ipv4->destination);
    }

    const auto setPorts = [this](const auto& segment, const char* name)
    {
        sourcePort = std::to_string(segment.sourcePort);
        destinationPort = std::to_string(segment.destinationPort);
        protocol = name;
    };
    if (packet.isTCP()) setPorts(std::get<TCPHeader>(packet.transport), "TCP");
    if (packet.isUDP()) setPorts(std::get<UDPHeader>(packet.transport), "UDP");
}
