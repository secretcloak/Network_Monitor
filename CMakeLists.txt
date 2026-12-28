cmake_minimum_required(VERSION 3.16)
project(network_monitor CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
add_compile_options(-Wall -Wextra)

find_package(Threads REQUIRED)

add_executable(network_monitor src/main.cpp)
target_link_libraries(network_monitor PRIVATE Threads::Threads)

enable_testing()
add_executable(packet_tests tests/packet_tests.cpp)
target_include_directories(packet_tests PRIVATE src)
add_test(NAME packet_tests COMMAND packet_tests)
