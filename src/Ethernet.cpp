#include "Ethernet.hpp"

#include <algorithm>
#include <iomanip>
#include <sstream>

std::optional<EthernetHeader> parseEthernet(const Packet& packet)
{
    // 获取原始数据包
    const auto& data = packet.data;

    // 检查以太网帧头是否完整
    if (data.size() < 14)
    {
        return std::nullopt;
    }

    EthernetHeader eth{};

    // 提取目的 MAC 地址
    std::copy_n(data.begin(), 6, eth.destination.begin());

    // 提取源 MAC 地址
    std::copy_n(data.begin() + 6, 6, eth.source.begin());

    // 解析 EtherType
    eth.etherType = static_cast<std::uint16_t>(
        (data[12] << 8) | data[13]
    );

    return eth;
}

// 将 MAC 地址格式化为十六进制字符串
std::string formatMac(const MacAddress& mac)
{
    std::ostringstream out;

    // 设置十六进制输出，不足位数使用 0 填充
    out << std::hex << std::setfill('0');

    for (std::size_t i = 0; i < mac.size(); ++i)
    {
        // 使用冒号分隔每个字节
        if (i > 0)
        {
            out << ':';
        }

        // 每个字节输出两位十六进制数字
        out << std::setw(2)
            << static_cast<unsigned>(mac[i]);
    }

    return out.str();
}