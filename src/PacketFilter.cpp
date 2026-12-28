#include "PacketFilter.hpp"

// 检查所有条件是否都未设置。端口为 0 也算已设置。
bool PacketFilter::empty() const
{
    return !ip && !sourceIP && !destinationIP &&
           !port && !sourcePort && !destinationPort && !protocol;
}

// 所有已设置的条件必须同时满足，任一条件不符即可提前返回。
bool PacketFilter::matches(const ParsedPacket& packet) const
{
    // 默认列表保留异常包，便于查看失败原因
    if (empty())
        return true;
    if (!packet.isValid() || !packet.ipv4)
        return false;

    // 等价于 *(packet.ipv4)，先访问成员，再解引用 optional，通过引用避免复制首部。
    const auto& header = *packet.ipv4;
    // 通用 IP 条件匹配任一端，只有两端都不匹配时才排除。
    if (ip && *ip != header.source && *ip != header.destination)
        return false;
    if (sourceIP && *sourceIP != header.source)
        return false;
    if (destinationIP && *destinationIP != header.destination)
        return false;

    // TCP 和 UDP 共用端口匹配规则
    // [&] 默认按引用捕获所需的外部局部变量。这里实际只隐式捕获 this 指针，两个形参无需捕获。
    const auto matchTransport = [&](const auto& segment, TransportProtocol type)
    {
        // 利用 || 短路求值，条件未设置时直接通过，有值时才解引用并比较。
        return (!protocol || *protocol == type) &&
               (!sourcePort || *sourcePort == segment.sourcePort) &&
               (!destinationPort || *destinationPort == segment.destinationPort) &&
               (!port || *port == segment.sourcePort || *port == segment.destinationPort);
    };

    // get_if 在 variant 保存对应类型时返回指针，否则返回 nullptr。
    if (const auto* tcp = std::get_if<TCPHeader>(&packet.transport))
        return matchTransport(*tcp, TransportProtocol::TCP);
    if (const auto* udp = std::get_if<UDPHeader>(&packet.transport))
        return matchTransport(*udp, TransportProtocol::UDP);
    return false;
}
