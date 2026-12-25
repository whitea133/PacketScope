#include <iostream>
#include <cstdint>

#include "PcapReader.hpp"

int main()
{
    PcapReader reader;

    // 读取 PCAP 文件
    if (!reader.read("samples/basic.pcap"))
    {
        std::cerr << reader.getError() << '\n';
        return 1;
    }

    // 获取全局文件头
    const auto& header = reader.getHeader();

    std::cout << "===== Global Header =====\n";

    std::cout << "Magic Number: 0x"
            << std::hex << header.magicNumber
            << std::dec << '\n';

    std::cout << "Version: "
            << header.versionMajor << "."
            << header.versionMinor << '\n';

    std::cout << "SnapLen: " << header.snapLen << '\n';
    std::cout << "LinkType: " << (header.linkType & 0xFFFFu) << '\n';

    // 获取所有数据包
    const auto& packets = reader.getPackets();

    std::uint64_t totalBytes = 0;

      // 遍历数据包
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

        totalBytes += packet.header.len;
    }

    
    // 输出读取统计
    std::cout << "\n===== Statistics =====\n";

    std::cout << "Total Packets: "
            << packets.size() << '\n';

    std::cout << "Total Bytes: "
            << totalBytes << '\n';

    return 0;
}