#include "PacketParser.hpp"

namespace PacketParser
{
ParsedPacket parse(const Packet& packet)
{
    ParsedPacket result{};
    result.number = packet.number;
    result.header = packet.header;
    result.ethernet = parseEthernet(packet);
    if (!result.ethernet)
        return result;

    if (result.ethernet->etherType != 0x0800)
    {
        result.status = ParseStatus::UnsupportedEtherType;
        return result;
    }

    result.ipv4 = parseIPv4(packet);
    if (!result.ipv4)
    {
        result.status = ParseStatus::InvalidIPv4;
        return result;
    }

    // 未重组的分片不能按完整传输层报文处理
    const auto& ip = *result.ipv4;
    if (ip.isFragmented())
    {
        result.status = ParseStatus::FragmentedIPv4;
        return result;
    }

    if (ip.protocol == 6)
    {
        const auto tcp = parseTCP(packet, ip);
        if (!tcp)
        {
            result.status = ParseStatus::InvalidTCP;
            return result;
        }
        result.transport = *tcp;
    }
    else if (ip.protocol == 17)
    {
        const auto udp = parseUDP(packet, ip);
        if (!udp)
        {
            result.status = ParseStatus::InvalidUDP;
            return result;
        }
        result.transport = *udp;
    }
    else
    {
        result.status = ParseStatus::UnsupportedProtocol;
        return result;
    }

    result.status = ParseStatus::Success;
    return result;
}

std::vector<ParsedPacket> parseAll(const std::vector<Packet>& packets)
{
    std::vector<ParsedPacket> results;
    results.reserve(packets.size());
    for (const auto& packet : packets)
        results.push_back(parse(packet));
    return results;
}

const char* statusText(ParseStatus status)
{
    switch (status)
    {
    case ParseStatus::Success:              return "OK";
    case ParseStatus::IncompleteEthernet:   return "Incomplete Ethernet header";
    case ParseStatus::UnsupportedEtherType: return "Unsupported EtherType";
    case ParseStatus::InvalidIPv4:          return "Invalid or incomplete IPv4 datagram";
    case ParseStatus::FragmentedIPv4:       return "IPv4 fragment skipped";
    case ParseStatus::InvalidTCP:           return "Invalid or incomplete TCP header";
    case ParseStatus::InvalidUDP:           return "Invalid or incomplete UDP datagram";
    case ParseStatus::UnsupportedProtocol:  return "Unsupported IP protocol";
    }
    return "Unknown status";
}
}
