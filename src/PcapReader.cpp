#include "PcapReader.hpp"

#include <fstream>
#include <utility>

namespace
{
    // 当前版本支持的 PCAP 魔数（小端机器读取小端文件）
    constexpr std::uint32_t PCAP_MAGIC = 0xA1B2C3D4;
    constexpr std::uint32_t PCAP_MAGIC_NS = 0xA1B23C4D;

    // Ethernet 链路类型
    constexpr std::uint32_t LINKTYPE_ETHERNET = 1;
    // 当前版本允许的单包最大捕获长度
    constexpr std::uint32_t MAX_PACKET_SIZE = 65535;
}

bool PcapReader::read(const std::string& filePath)
{
    // 清除上一次读取的数据
    header_ = {};
    packets_.clear();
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
        error_ = "Incomplete PCAP global header.";
        return false;
    }

    // 检查文件格式及字节序
    if (header.magicNumber != PCAP_MAGIC &&
        header.magicNumber != PCAP_MAGIC_NS)
    {
        error_ = "Invalid PCAP format or unsupported byte order.";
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

    while (true)
    {
        Packet packet{};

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
            error_ = "Incomplete packet header.";
            return false;
        }

        // 小数部分必须小于一秒。输出时 setw 只补零，无法纠正越界的数值。
        const bool nanos = header.magicNumber == PCAP_MAGIC_NS;
        const auto limit = nanos ? 1'000'000'000u : 1'000'000u;
        if (packet.header.tsFraction >= limit)
        {
            error_ = "Invalid timestamp in packet " + std::to_string(packets.size() + 1)
                   + ": " + std::to_string(packet.header.tsFraction)
                   + (nanos ? " ns" : " us") + " (expected 0.." + std::to_string(limit - 1) + ").";
            return false;
        }

        // 检查捕获长度是否合法
        if (packet.header.capLen > header.snapLen ||
            packet.header.capLen > packet.header.len ||
            packet.header.capLen > MAX_PACKET_SIZE)
        {
            error_ = "Invalid captured packet length.";
            return false;
        }

        // 设置原始数据包序号
        packet.number = packets.size() + 1;

        // 根据实际捕获长度分配内存
        packet.data.resize(packet.header.capLen);

        // 读取原始数据
        if (!packet.data.empty() &&
            !file.read(reinterpret_cast<char*>(packet.data.data()),
                    packet.header.capLen))
        {
            error_ = "Incomplete packet data.";
            return false;
        }

        // 移动数据包，避免复制原始字节数组
        packets.push_back(std::move(packet));
    }

    // 全部读取成功后保存结果
    header_ = header;
    packets_ = std::move(packets);

    return true;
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