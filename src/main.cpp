#include <iostream>
#include <iomanip>
#include <string>
#include <cstdint>

#include "PcapReader.hpp"
#include "Ethernet.hpp"
#include "IPv4.hpp"
#include "TCP.hpp"
#include "UDP.hpp"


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

    // ==================== 2. 初始化统计变量 ====================

    const auto& packets = reader.getPackets();

    std::uint64_t tcpCount = 0, udpCount = 0;
    std::uint64_t tcpBytes = 0, udpBytes = 0;

    // ==================== 3. 遍历数据包 ====================

    for (const auto& packet : packets)
    {
        std::cout << "\n===== Packet "
                << packet.number << " =====\n";

        std::cout << "Timestamp: "
                << packet.header.tsSec << '\n';

        std::cout << "Fraction: "
                << packet.header.tsFraction << '\n';

        std::cout << "Captured Length: "
                << packet.header.capLen << '\n';

        std::cout << "Original Length: "
                << packet.header.len << '\n';

        if (packet.isTruncated())
        {
            std::cout << "Warning: Packet truncated!\n";
        }

        // ==================== Ethernet 解析 ====================

        const auto eth = parseEthernet(packet);

        if (!eth)
        {
            std::cout << "Incomplete Ethernet header!\n";
            continue;
        }

        std::cout << "Source MAC: "
                  << formatMac(eth->source) << '\n';

        std::cout << "Destination MAC: "
                  << formatMac(eth->destination) << '\n';

        std::cout << "EtherType: 0x"
                  << std::hex << std::setw(4)
                  << std::setfill('0') << eth->etherType
                  << std::dec << '\n';

        // 跳过非 IPv4 数据包
        if (eth->etherType != 0x0800)
        {
            std::cout << "Unsupported EtherType\n";
            continue;
        }

        // ==================== IPv4 解析 ====================

        const auto ip = parseIPv4(packet);

        if (!ip)
        {
            std::cout << "Invalid or incomplete IPv4 datagram\n";
            continue;
        }

        std::cout << "Source IP: "
                  << formatIPv4(ip->source) << '\n';

        std::cout << "Destination IP: "
                  << formatIPv4(ip->destination) << '\n';

        std::cout << "IP Header Length: "
                  << +ip->headerLength << '\n';

        std::cout << "IP Total Length: "
                  << ip->totalLength << '\n';

        std::cout << "TTL: "
                  << +ip->ttl << '\n';

        std::cout << "Protocol: "
                  << +ip->protocol << '\n';

        // 跳过 IPv4 分片
        if (ip->isFragmented())
        {
            std::cout << "IPv4 fragment skipped\n";
            continue;
        }

        // 仅在传输层解析成功后统计原始帧长度
        if (ip->protocol == 6)
        {
            const auto tcp = parseTCP(packet, *ip);
            if (!tcp)
            {
                std::cout << "Invalid or incomplete TCP header\n";
                continue;
            }

            std::cout << "Transport: TCP\n"
                      << "Source Port: " << tcp->sourcePort << '\n'
                      << "Destination Port: " << tcp->destinationPort << '\n'
                      << "Sequence: " << tcp->sequence << '\n'
                      << "Acknowledgment: " << tcp->acknowledgment << '\n'
                      << "TCP Header Length: " << +tcp->headerLength << '\n'
                      << "Flags: " << formatTCPFlags(tcp->flags) << '\n'
                      << "Window: " << tcp->window << '\n'
                      << "Checksum: " << tcp->checksum << '\n';

            ++tcpCount;
            tcpBytes += packet.header.len;
        }
        else if (ip->protocol == 17)
        {
            const auto udp = parseUDP(packet, *ip);
            if (!udp)
            {
                std::cout << "Invalid or incomplete UDP header\n";
                continue;
            }

            std::cout << "Transport: UDP\n"
                      << "Source Port: " << udp->sourcePort << '\n'
                      << "Destination Port: " << udp->destinationPort << '\n'
                      << "UDP Length: " << udp->length << '\n'
                      << "Checksum: " << udp->checksum << '\n';

            ++udpCount;
            udpBytes += packet.header.len;
        }
        else
        {
            std::cout << "Unsupported IP protocol\n";
        }
    }

    // ==================== 4. 输出统计结果 ====================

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
