# 1. 指定 CMake 最低版本
cmake_minimum_required(VERSION 3.21)

# 2. 定义项目名称、以及使用的编程语言
project(PacketScope LANGUAGES CXX)

# 使用 C++17 标准
set(CMAKE_CXX_STANDARD 17)

# 设置可执行文件输出目录
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${PROJECT_SOURCE_DIR}/bin)

# 自动收集 src 目录下的源文件
aux_source_directory(src SRC_LIST)

# 创建可执行程序
add_executable(PacketScope ${SRC_LIST})

# 添加头文件搜索目录
target_include_directories(PacketScope PRIVATE include)

# MSVC 使用 UTF-8 编码
if(MSVC)
    target_compile_options(PacketScope PRIVATE /utf-8)
endif()