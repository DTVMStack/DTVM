add_executable(nativePerf EXCLUDE_FROM_ALL ${CMAKE_CURRENT_LIST_DIR}/benchmark.cpp)
target_link_libraries(nativePerf PRIVATE dtvmcore)
