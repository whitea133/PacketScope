#include "CsvExporter.hpp"

#include <iomanip>

bool CsvExporter::open(const std::filesystem::path& directory, bool includeStatus)
{
    std::error_code error;
    if (!std::filesystem::create_directories(directory, error))
        return false;

    packets_.open(directory / "packets.csv");
    ips_.open(directory / "ip_stats.csv");
    protocols_.open(directory / "protocol_stats.csv");
    if (!packets_ || !ips_ || !protocols_)
        return false;

    includeStatus_ = includeStatus;
    packets_ << "packet,timestamp_seconds,src_mac,dst_mac,src_ip,dst_ip,src_port,dst_port,"
                "protocol,frame_len,caplen,ip_header_len,ip_total_len,ttl,tcp_seq,tcp_ack,"
                "tcp_flags_hex,tcp_header_len,udp_len";
    if (includeStatus_) packets_ << ",status";
    packets_ << '\n';
    ips_ << "ip,sent_packets,received_packets,sent_bytes,received_bytes,total_bytes\n";
    protocols_ << "protocol,packets,bytes\n";
    return packets_ && ips_ && protocols_;
}

void CsvExporter::writePacket(const ParsedPacket& p, const PacketRow& row)
{
    // 整秒省略小数部分，其余时间戳保留原始精度。
    packets_ << row.number << ','
             << (p.header.tsFraction ? row.timestamp : std::to_string(p.header.tsSec)) << ',';
    if (p.ethernet)
        packets_ << formatMac(p.ethernet->source) << ',' << formatMac(p.ethernet->destination);
    else
        packets_ << ',';

    packets_ << ',' << row.source << ',' << row.destination << ',' << row.sourcePort
             << ',' << row.destinationPort << ',' << row.protocol << ',' << row.length
             << ',' << p.header.capLen << ',';

    // uint8_t 在输出流中会被当成字符，使用一元 + 提升为整数。
    if (p.ipv4)
        packets_ << +p.ipv4->headerLength << ',' << p.ipv4->totalLength << ',' << +p.ipv4->ttl;
    else
        packets_ << ",,";

    // TCP 和 UDP 专属字段互斥，不适用的字段留空。序列号和确认号使用绝对值。
    if (const auto* tcp = std::get_if<TCPHeader>(&p.transport))
        packets_ << ',' << tcp->sequence << ',' << tcp->acknowledgment
                 << ",0x" << std::hex << +tcp->flags << std::dec << ',' << +tcp->headerLength;
    else
        packets_ << ",,,,";
    packets_ << ',';
    if (const auto* udp = std::get_if<UDPHeader>(&p.transport))
        packets_ << udp->length;
    if (includeStatus_)
        packets_ << ',' << std::quoted(row.status, '"', '"');
    packets_ << '\n';
}

bool CsvExporter::finish(const std::vector<IPStatistics>& ranking,
                         std::uint64_t tcpCount, std::uint64_t tcpBytes,
                         std::uint64_t udpCount, std::uint64_t udpBytes)
{
    // 直接使用终端显示的排名，保持流量降序、并列按 IP 升序。
    for (const auto& ip : ranking)
        ips_ << formatIPv4(ip.address) << ',' << ip.sentPackets << ',' << ip.receivedPackets
             << ',' << ip.sentBytes << ',' << ip.receivedBytes << ',' << ip.totalBytes() << '\n';

    // 每帧只计一次，不能累加各 IP 的收发总量。
    protocols_ << "TCP," << tcpCount << ',' << tcpBytes << '\n'
               << "UDP," << udpCount << ',' << udpBytes << '\n'
               << "Total," << tcpCount + udpCount << ',' << tcpBytes + udpBytes << '\n';
    packets_.close();
    ips_.close();
    protocols_.close();
    return packets_ && ips_ && protocols_;
}
