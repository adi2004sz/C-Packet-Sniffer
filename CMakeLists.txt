cmake_minimum_required(VERSION 3.24)
project(sniffer CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

option(SANITIZE "Build with AddressSanitizer and UBSan" OFF)
option(FUZZ "Build the fuzz target (needs Clang)" OFF)

add_compile_options(-Wall -Wextra -Wpedantic -Wno-missing-field-initializers)
if(SANITIZE OR FUZZ)
  add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all -g)
  add_link_options(-fsanitize=address,undefined)
endif()
if(FUZZ)
  add_compile_options(-fsanitize=fuzzer-no-link)
endif()

add_library(core src/bytes.cpp src/protocols.cpp src/packet.cpp src/login.cpp src/burst.cpp src/detector.cpp
            src/stats.cpp src/dashboard.cpp src/json.cpp src/capture.cpp)
target_include_directories(core PUBLIC src)
target_link_libraries(core PUBLIC pcap)

add_executable(sniffer src/main.cpp src/screen.cpp)
target_link_libraries(sniffer PRIVATE core)
install(TARGETS sniffer)

include(CTest)
if(BUILD_TESTING)
  include(FetchContent)
  FetchContent_Declare(googletest URL https://github.com/google/googletest/archive/refs/tags/v1.15.2.tar.gz
                       FIND_PACKAGE_ARGS NAMES GTest)
  FetchContent_MakeAvailable(googletest)
  include(GoogleTest)

  add_executable(tests tests/bytes_test.cpp tests/protocols_test.cpp tests/packet_test.cpp tests/detector_test.cpp tests/stats_test.cpp tests/report_test.cpp tests/capture_test.cpp)
  target_link_libraries(tests PRIVATE core GTest::gtest_main)
  gtest_discover_tests(tests)
endif()

if(FUZZ)
  add_executable(fuzz_packet fuzz/fuzz_packet.cpp)
  target_link_libraries(fuzz_packet PRIVATE core)
  target_link_options(fuzz_packet PRIVATE -fsanitize=fuzzer)
endif()
