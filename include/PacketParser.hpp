#pragma once

#include "ParsedPacket.hpp"
#include <vector>

// 逐层解析离线数据包
namespace PacketParser
{
    ParsedPacket parse(const Packet& packet);
    std::vector<ParsedPacket> parseAll(const std::vector<Packet>& packets);
    const char* statusText(ParseStatus status);
}
