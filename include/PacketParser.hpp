/**
 * @file PacketParser.hpp
 * @brief 组织各层解析函数，把原始 Packet 转换为 ParsedPacket。
 *
 * parse 依次解析 Ethernet II、IPv4，再按协议号选择 TCP 或 UDP。
 * 遇到不支持的协议、分片或无效数据时，保留已解析的首部并记录停止原因。
 * parseAll 按原顺序为每个输入包生成一条结果，statusText 将状态转换为提示文字。
 */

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
