/**
 * @file ParsedPacket.hpp
 * @brief 保存单个包的解析结果，供列表展示、条件筛选和流量统计使用。
 *
 * 保留原始包号和 PCAP 记录头，不复制原始帧字节。ethernet 和 ipv4 仅在对应层解析成功时有值。
 * transport 保存 TCP 首部、UDP 首部或空状态。isValid() 表示已成功解析到 TCP 或 UDP。
 * 如果解析中途停止，可查看 status 和已成功解析的各层字段。
 */

#pragma once

#include "Packet.hpp"
#include "Ethernet.hpp"
#include "IPv4.hpp"
#include "TCP.hpp"
#include "UDP.hpp"
#include <optional>
#include <variant>

enum class ParseStatus
{
    Success, IncompleteEthernet, UnsupportedEtherType, InvalidIPv4,
    FragmentedIPv4, InvalidTCP, InvalidUDP, UnsupportedProtocol
};

// 保留已解析的各层信息，不复制原始帧数据
struct ParsedPacket
{
    std::uint64_t number{};
    PcapPacketHeader header{};
    std::optional<EthernetHeader> ethernet;
    std::optional<IPv4Header> ipv4;
    std::variant<std::monostate, TCPHeader, UDPHeader> transport;
    ParseStatus status = ParseStatus::IncompleteEthernet;

    bool isValid() const { return status == ParseStatus::Success; }
    bool isTCP() const { return std::holds_alternative<TCPHeader>(transport); }
    bool isUDP() const { return std::holds_alternative<UDPHeader>(transport); }
};
