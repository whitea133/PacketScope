/**
 * @file PacketRow.hpp
 * @brief 将一个已解析的数据包转换为列表中一行可直接显示的文字。
 *
 * PacketRow 中的 Row 指表格的一行。每个对象只对应一个包。
 * ParsedPacket 保存协议字段的原始类型，供筛选和统计使用。
 * PacketRow 的构造函数从中取出需要展示的字段，统一转换为字符串。
 * 例如，源 IP 的四个字节 {10, 0, 0, 2} 会变成 "10.0.0.2"。
 *
 * 终端列表、单包详情和 CSV 导出共用这些字符串，避免各自拼接时间戳、
 * 转换 IP 或判断异常状态。列宽和 CSV 转义由各自的输出代码处理。
 * 如果只解析到 IPv4 层，仍保留 IP 地址，未知端口则留空。
 * 终端把空字段显示为 "-"，CSV 保留空值，以区别于有效端口 0。
 *
 * @code
 * const PacketRow row(packet, 6);  // 从微秒精度的抓包记录生成一行
 * std::cout << row.source;         // 例如输出 10.0.0.2
 * @endcode
 */
#pragma once

#include "ParsedPacket.hpp"
#include <string>

struct PacketRow
{
    // 原始包序号、带小数的时间戳、源 IP 和目的 IP
    std::string number, timestamp, source, destination;
    // 两端端口、传输层协议、原始帧长度（len，字节）和解析状态
    std::string sourcePort, destinationPort, protocol, length, status;

    // packet 提供解析结果。precision 指定时间戳小数位数，微秒用 6，纳秒用 9。
    PacketRow(const ParsedPacket& packet, int precision);
};
