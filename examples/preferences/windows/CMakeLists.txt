cmake_minimum_required(VERSION 3.16)
project(Theme LANGUAGES CXX)
add_executable(theme main.cpp)
target_link_libraries(theme PRIVATE advapi32)
