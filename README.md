# PacketScope

用 C++17 开发的离线网络抓包分析器，作为 C++ 理论课期末项目。

## 当前进度

已在 Windows 上验证 CMake 和 MSVC 的构建与调试流程。当前示例输出 `sum = 30`。下一步将读取经典 PCAP 文件头，后续计划支持 Ethernet、IPv4、TCP 和 UDP 解析，以及组合筛选和流量统计。

## 构建与运行

在项目根目录打开 PowerShell，使用 CMake 3.21 或更高版本和 Visual Studio 2022 的 C++ 桌面开发工具。

```powershell
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Debug
.\bin\Debug\PacketScope.exe
```

新增或删除 `src` 下的源文件后，执行 `cmake -B build` 更新文件列表，再重新构建。

课程样例和本地抓包文件不随仓库分发。当前示例无需样例数据。

## 许可证

[MIT](LICENSE)
