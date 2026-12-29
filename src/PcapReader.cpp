#include "PcapReader.hpp"

#include "ByteUtils.hpp"
#include <fstream>
#include <new>
#include <stdexcept>
#include <utility>

namespace
{
    // 转换为本机字节序后的微秒和纳秒魔数
    constexpr std::uint32_t PCAP_MAGIC = 0xA1B2C3D4;
    constexpr std::uint32_t PCAP_MAGIC_NS = 0xA1B23C4D;

    // Ethernet 链路类型
    constexpr std::uint32_t LINKTYPE_ETHERNET = 1;
    // 当前版本允许的单包最大捕获长度
    constexpr std::uint32_t MAX_PACKET_SIZE = 65535;
}

int PcapReader::timestampPrecision() const
{
    return header_.magicNumber == PCAP_MAGIC_NS ? 9 : 6;
}

bool PcapReader::read(const std::string& filePath)
try
{
    bigEndian_ = false;
    // 清除上一次读取的数据
    header_ = {};
    std::vector<Packet>().swap(packets_); // 释放上一次读取占用的容量
    error_.clear();

    // 打开文件
    std::ifstream file(filePath, std::ios::binary);

    if (!file.is_open())
    {
        error_ = "Failed to open file: " + filePath;
        return false;
    }

    // 读取全局文件头
    PcapGlobalHeader header{};

    if (!file.read(reinterpret_cast<char*>(&header), sizeof(header)))
    {
        error_ = file.bad() ? "I/O error reading PCAP global header." : "Incomplete PCAP global header.";
        return false;
    }

    // 先记录文件中的首字节。两种大端魔数均以 A1 开头。
    const bool bigEndian = *reinterpret_cast<const unsigned char*>(&header.magicNumber) == 0xA1;
    // 交换与否取决于文件和本机的相对字节序，与时间精度无关。
    const bool needsSwap = header.magicNumber == swap32(PCAP_MAGIC) ||
                           header.magicNumber == swap32(PCAP_MAGIC_NS);
    if (needsSwap)
    {
        header.magicNumber = swap32(header.magicNumber);
        header.versionMajor = swap16(header.versionMajor);
        header.versionMinor = swap16(header.versionMinor);
        header.reserved1 = swap32(header.reserved1);
        header.reserved2 = swap32(header.reserved2);
        header.snapLen = swap32(header.snapLen);
        header.linkType = swap32(header.linkType);
    }
    else if (header.magicNumber != PCAP_MAGIC && header.magicNumber != PCAP_MAGIC_NS)
    {
        error_ = "Invalid classic PCAP magic number.";
        return false;
    }

    // 检查 PCAP 版本
    if (header.versionMajor != 2 || header.versionMinor != 4)
    {
        error_ = "Unsupported PCAP version.";
        return false;
    }

    // 检查链路层类型，低16位表示 LinkType
    if ((header.linkType & 0xFFFFu) != LINKTYPE_ETHERNET)
    {
        error_ = "Unsupported link type. Ethernet required.";
        return false;
    }

    // 检查最大捕获长度
    if (header.snapLen == 0)
    {
        error_ = "Invalid snapshot length.";
        return false;
    }

    // 暂存读取结果，避免读取失败时留下不完整的数据
    std::vector<Packet> packets;

    const bool nanos = header.magicNumber == PCAP_MAGIC_NS;
    const auto limit = nanos ? 1'000'000'000u : 1'000'000u;

    while (true)
    {
        Packet packet{};
        packet.number = packets.size() + 1;

        // 读取数据包记录头
        file.read(reinterpret_cast<char*>(&packet.header),
                sizeof(packet.header));

        // 正常到达文件末尾
        if (file.eof() && file.gcount() == 0 && !file.bad())
        {
            break;
        }

        // 检查数据包记录头是否完整
        if (!file)
        {
            error_ = (file.bad() ? "I/O error reading header of packet " : "Incomplete header of packet ")
                   + std::to_string(packet.number) + ".";
            return false;
        }

        // 在校验时间戳和分配内存之前转换记录头，不交换后面的帧数据。
        if (needsSwap)
        {
            auto& record = packet.header;
            record.tsSec = swap32(record.tsSec);
            record.tsFraction = swap32(record.tsFraction);
            record.capLen = swap32(record.capLen);
            record.len = swap32(record.len);
        }

        if (packet.header.tsFraction >= limit)
        {
            error_ = "Invalid timestamp in packet " + std::to_string(packet.number)
                   + ": " + std::to_string(packet.header.tsFraction)
                   + (nanos ? " ns" : " us") + " (expected 0.." + std::to_string(limit - 1) + ").";
            return false;
        }

        // 检查捕获长度是否合法
        if (packet.header.capLen > header.snapLen ||
            packet.header.capLen > packet.header.len ||
            packet.header.capLen > MAX_PACKET_SIZE)
        {
            error_ = "Invalid captured length in packet " + std::to_string(packet.number)
                   + ": caplen=" + std::to_string(packet.header.capLen)
                   + ", len=" + std::to_string(packet.header.len)
                   + ", snaplen=" + std::to_string(header.snapLen)
                   + ", reader limit=" + std::to_string(MAX_PACKET_SIZE) + ".";
            return false;
        }

        // 根据实际捕获长度分配内存
        packet.data.resize(packet.header.capLen);

        // 读取原始数据
        if (!packet.data.empty() &&
            !file.read(reinterpret_cast<char*>(packet.data.data()),
                    packet.header.capLen))
        {
            error_ = (file.bad() ? "I/O error reading data of packet " : "Incomplete data of packet ")
                   + std::to_string(packet.number) + ": expected " + std::to_string(packet.header.capLen)
                   + " bytes, got " + std::to_string(file.gcount()) + ".";
            return false;
        }

        // 移动数据包，避免复制原始字节数组
        packets.push_back(std::move(packet));
    }

    // 全部读取成功后保存结果
    bigEndian_ = bigEndian;
    header_ = header;
    packets_ = std::move(packets);

    return true;
}

catch (const std::bad_alloc&)
{
    // 局部 packets 已在栈展开时释放，避免暴露部分读取的结果。
    error_ = "Insufficient memory while reading PCAP.";
    return false;
}
catch (const std::length_error&)
{
    error_ = "PCAP exceeds container capacity.";
    return false;
}

// 获取全局文件头
const PcapGlobalHeader& PcapReader::getHeader() const
{
    return header_;
}

// 获取数据包集合
const std::vector<Packet>& PcapReader::getPackets() const
{
    return packets_;
}

// 获取错误信息
const std::string& PcapReader::getError() const
{
    return error_;
}