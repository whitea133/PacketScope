#include <iostream>
#include <iomanip>
#include <sstream>
#include <string>
#include <cstdint>

#include "PcapReader.hpp"
#include "Ethernet.hpp"


int main(int argc, char* argv[])
{
    PcapReader reader;

    // 支持命令行指定文件路径，默认读取 basic.pcap
    const std::string filePath =
        argc > 1 ? argv[1] : "samples/basic.pcap";

    // 读取 PCAP 文件
    if (!reader.read(filePath))
    {
        std::cerr << reader.getError() << '\n';
        return 1;
    }

    // ==================== 1. 输出全局文件头 ====================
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

    std::uint64_t parsedPackets = 0;  // 成功读取帧头的包数
    std::uint64_t totalBytes = 0;     // 对应的原始帧总长度

    for (const auto& packet : packets)
    {
        std::cout << "\n===== Packet "
                << packet.number << " =====\n";

        // 输出数据包记录头信息
        std::cout << "Timestamp: "
                << packet.header.tsSec << '\n';

        std::cout << "Fraction: "
                << packet.header.tsFraction << '\n';

        std::cout << "Captured Length: "
                << packet.header.capLen << '\n';

        std::cout << "Original Length: "
                << packet.header.len << '\n';

        // 判断数据包是否被截断
        if (packet.isTruncated())
        {
            std::cout << "Warning: Packet truncated!\n";
        }

        // 解析以太网帧头
        const auto eth = parseEthernet(packet);

        // 帧头不完整，跳过当前数据包
        if (!eth)
        {
            std::cout << "Incomplete Ethernet header!\n";
            continue;
        }

        // 输出源 MAC 地址
        std::cout << "Source MAC: "
                << formatMac(eth->source) << '\n';

        // 输出目的 MAC 地址
        std::cout << "Destination MAC: "
                << formatMac(eth->destination) << '\n';

        // 输出以太网协议类型
        std::cout << "EtherType: 0x"
                << std::hex << std::setw(4)
                << std::setfill('0') << eth->etherType
                << std::dec << '\n';

        // 更新统计信息
        ++parsedPackets;
        totalBytes += packet.header.len;
    }

    // ==================== 4. 输出统计结果 ====================

    std::cout << "\n===== Statistics =====\n";

    std::cout << "Total Packets: "
            << packets.size() << '\n';

    std::cout << "Parsed Packets: "
                << parsedPackets << '\n';

    std::cout << "Total Bytes: "
                << totalBytes << '\n';

    return 0;
}   