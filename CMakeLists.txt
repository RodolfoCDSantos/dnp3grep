cmake_minimum_required(VERSION 3.16)
project(dnp3grep VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(PCAP REQUIRED libpcap)
find_package(Curses REQUIRED)

add_executable(dnp3grep src/main.c)
target_include_directories(dnp3grep PRIVATE ${PCAP_INCLUDE_DIRS} ${CURSES_INCLUDE_DIRS})
target_link_libraries(dnp3grep PRIVATE ${PCAP_LIBRARIES} ${CURSES_LIBRARIES})
target_compile_options(dnp3grep PRIVATE -Wall -Wextra)

install(TARGETS dnp3grep RUNTIME DESTINATION bin)
