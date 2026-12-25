cmake_minimum_required(VERSION 3.28)
project(hello C CXX)

include(FetchContent)
set(LANTERN_CURL ON)
FetchContent_Declare(lantern
  URL https://github.com/boreale-labs/lantern-sdk/releases/download/v{v}/lantern-sdk-{v}.tar.gz
  SOURCE_SUBDIR c)
FetchContent_MakeAvailable(lantern)

add_executable(read read.c)
target_link_libraries(read PRIVATE Lantern::c_static)
