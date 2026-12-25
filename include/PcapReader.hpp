#pragma once
#include <string>
#include <vector>

#include "Packet.hpp"

class PcapReader {
private:
    PcapGlobalHeader header_{};     // 全局文件头
    std::vector<Packet> packets_;   // 所有数据包
    std::string error_;            // 错误信息

public:
    // 读取 PCAP 文件
    bool read(const std::string& filePath);

    // 获取全局文件头
    const PcapGlobalHeader& getHeader() const;

    // 获取所有数据包
    const std::vector<Packet>& getPackets() const;

    // 获取错误信息
    const std::string& getError() const;
};