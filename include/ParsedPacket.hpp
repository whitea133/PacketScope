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
