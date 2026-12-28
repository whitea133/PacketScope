/**
 * @file PcapReader.hpp
 * @brief 从本地经典 PCAP 文件读取全局头和原始帧，供 PacketParser 解析。
 *
 * read() 检查文件格式、以太网链路类型和记录长度，再逐条读取 Packet。
 * 成功后通过 getHeader() 和 getPackets() 访问读取结果，失败时用 getError() 查看原因。
 * 各层协议字段由后续解析器提取。
 */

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