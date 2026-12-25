cmake_minimum_required(VERSION 3.28)
project(hello CXX)

include(FetchContent)
set(LANTERN_CURL ON)
FetchContent_Declare(lantern
  URL https://github.com/boreale-labs/lantern-sdk/releases/download/v{v}/lantern-sdk-{v}.tar.gz
  SOURCE_SUBDIR cpp)
FetchContent_MakeAvailable(lantern)

add_executable(read read.cpp)
target_link_libraries(read PRIVATE Lantern::lantern Lantern::curl)
