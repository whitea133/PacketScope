/**
 * @file CommandLine.hpp
 * @brief 将命令行参数解析为文件路径、筛选条件、查询包号和导出目录。
 *
 * parse 按输入顺序处理选项，区分正常执行、显示帮助和参数错误。
 * 原始包号从 1 开始，是否超出文件范围由读取完成后的调用方检查。
 */
#pragma once

#include "PacketFilter.hpp"
#include <cstddef>
#include <optional>
#include <string>

namespace CommandLine
{
    struct Options
    {
        std::string filePath = "samples/basic.pcap";
        PacketFilter filter;
        std::optional<std::size_t> packetNumber;
        std::string exportPath;
    };

    enum class Result { Run, Help, Error };

    Result parse(int argc, char* argv[], Options& options);
}
