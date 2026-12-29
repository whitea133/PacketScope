# PacketScope 运行说明

## 构建

在 Windows x64 上安装 Visual Studio 2022 的“使用 C++ 的桌面开发”工作负载和 CMake 3.21 或更高版本。程序仅使用 C++ 标准库。验证环境为 MSVC 19.40.33812.0、CMake 4.5.2，使用 C++17、/utf-8 和 Debug 配置（/MDd /Od /Zi）。

在含有 `CMakeLists.txt` 的项目根目录打开 PowerShell，执行以下命令。

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Debug
$exe = ".\bin\Debug\PacketScope.exe"
& $exe --help
```

## 打开文件

```powershell
& $exe "D:\captures\example.pcap"
```

将路径换成自己的文件。省略路径时默认从当前工作目录读取 `samples/basic.pcap`。Git 仓库不包含抓包和参考数据。复现下方演示和自动测试前，将配套的 `samples` 目录放在项目根目录。

支持经典 PCAP 2.4 的大小端、微秒和纳秒时间戳。支持无 VLAN 的 Ethernet II、未分片 IPv4 和 TCP、UDP。程序将文件读入内存，单帧捕获长度上限为 65535 字节。请勿直接使用 pcapng 文件。

## 筛选、查看和导出

在同一个 PowerShell 窗口中依次运行。每行独立启动程序，筛选条件只在本次命令内有效。

```powershell
& $exe samples/basic.pcap
& $exe samples/basic.pcap --ip 10.0.0.2
& $exe samples/basic.pcap --ip 10.0.0.2 --protocol TCP
& $exe samples/basic.pcap --ip 10.0.0.2 --protocol TCP --clear --packet 6 --export demo
```

| 操作 | 原始包序号 | 总帧长（字节） |
| --- | --- | ---: |
| 打开文件 | 1～6 | 374 |
| 筛选 IP | 1～5 | 300 |
| 再限定 TCP | 1、2、3 | 180 |
| 清除条件并导出 | 1～6 | 374 |

第 6 包时间戳为 `1700000005.000000`，从 `10.0.0.3:51000` 发往 `10.0.0.10:443`，协议为 TCP，帧长为 74 字节。

- `--ip` 和 `--port` 匹配任一端。`--port 9000` 可选出第 4、5 包。端口范围为 0～65535。
- `--src-ip`、`--dst-ip`、`--src-port`、`--dst-port` 限定方向。`--protocol` 接受 TCP 或 UDP。不同条件取交集。
- `--clear` 清除本次命令中此前指定的筛选条件。`--packet N` 按从 1 开始的原始序号额外显示单包信息，不改变列表和导出范围。
- `--export demo` 将当前列表和统计保存到新目录。重复运行请换用尚不存在的目录名，如 `demo2`。

## 核对结果

`packets.csv` 保存逐包字段，可与 `samples/expected_packets.csv` 对照。解析以实际捕获长度 caplen 为边界。未筛选时可在 Status 列查看不支持或数据不足的包，这些包不计入流量统计。

`protocol_stats.csv` 按原始帧长 len 统计成功解析的包。完整样例中 TCP 为 4 包、254 字节，UDP 为 2 包、120 字节。

`ip_stats.csv` 可与 `samples/expected_ip_stats.csv` 对照。每包分别计入源 IP 的发送量和目的 IP 的接收量。按收发总字节数降序排列，并列时按 IPv4 地址数值升序排列。所有 IP 收发量之和会重复计算每个包，文件总流量以协议统计的 Total 为准。

## 自动测试

保留完整的配套样例目录，包括上述参考文件、basic.pcap、empty.pcap、short_frame.pcap、unsupported_linktype.pcap 和 README.txt。在项目根目录执行以下命令。

```powershell
.\tests\run_tests.ps1
```

预期 37 项通过、0 项失败。每次执行会覆盖 `tests/results.csv`，其中记录输入、预期、实际结果、依据和判定。需要保留历史记录时请先备份。若测试失败，先检查样例路径和 Debug 程序是否已更新。
