#include <sstream>
#include <iostream>
#include <iomanip>
#include <string>
#include <cstdint>

#include "PcapReader.hpp"
#include "PacketParser.hpp"


int main(int argc, char* argv[])
{
    PcapReader reader;

    // 支持命令行指定文件路径
    const std::string filePath =
        argc > 1 ? argv[1] : "samples/basic.pcap";

    // 读取 PCAP 文件
    if (!reader.read(filePath))
    {
        std::cerr << reader.getError() << '\n';
        return 1;
    }

    // ==================== 1. 全局文件头 ====================

    const auto& header = reader.getHeader();

    std::cout << "===== Global Header =====\n";

    std::cout << "Magic Number: 0x"
              << std::hex << header.magicNumber
              << std::dec << '\n';

    std::cout << "Version: "
              << header.versionMajor << "."
              << header.versionMinor << '\n';

    std::cout << "SnapLen: " << header.snapLen << '\n';

    std::cout << "LinkType: "
              << (header.linkType & 0xFFFFu) << '\n';

    const auto packets = PacketParser::parseAll(reader.getPackets());
    const int precision = header.magicNumber == 0xA1B23C4Du ? 9 : 6;
    std::uint64_t tcpCount = 0, udpCount = 0;
    std::uint64_t tcpBytes = 0, udpBytes = 0;

    std::cout << "\n===== Packets =====\n" << std::left
              << std::setw(7) << "No." << std::setw(22) << "Timestamp"
              << std::setw(17) << "Source" << std::setw(17) << "Destination"
              << std::setw(9) << "SrcPort" << std::setw(9) << "DstPort"
              << std::setw(10) << "Protocol" << "Length\n";

    for (const auto& packet : packets)
    {
        std::ostringstream time;
        time << packet.header.tsSec << '.' << std::setfill('0')
             << std::setw(precision) << packet.header.tsFraction;
        std::cout << std::setw(7) << packet.number << std::setw(22) << time.str();

        if (!packet.isValid())
        {
            std::cout << PacketParser::statusText(packet.status) << '\n';
            continue;
        }

        const auto& ip = *packet.ipv4;
        std::cout << std::setw(17) << formatIPv4(ip.source)
                  << std::setw(17) << formatIPv4(ip.destination);

        // 仅统计传输层解析成功的原始帧长度
        if (const auto* tcp = std::get_if<TCPHeader>(&packet.transport))
        {
            std::cout << std::setw(9) << tcp->sourcePort
                      << std::setw(9) << tcp->destinationPort << std::setw(10) << "TCP";
            ++tcpCount;
            tcpBytes += packet.header.len;
        }
        else
        {
            const auto& udp = std::get<UDPHeader>(packet.transport);
            std::cout << std::setw(9) << udp.sourcePort
                      << std::setw(9) << udp.destinationPort << std::setw(10) << "UDP";
            ++udpCount;
            udpBytes += packet.header.len;
        }
        std::cout << packet.header.len;
        if (packet.header.capLen < packet.header.len)
            std::cout << " (truncated)";
        std::cout << '\n';
    }

    std::cout << "\n===== Statistics =====\n"
              << "Total Packets: " << packets.size() << '\n'
              << "Parsed Packets: " << tcpCount + udpCount << '\n'
              << "TCP Packets: " << tcpCount << '\n'
              << "TCP Bytes: " << tcpBytes << '\n'
              << "UDP Packets: " << udpCount << '\n'
              << "UDP Bytes: " << udpBytes << '\n'
              << "Total Bytes: " << tcpBytes + udpBytes << '\n';

    return 0;
}
