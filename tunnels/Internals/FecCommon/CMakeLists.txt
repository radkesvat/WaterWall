add_subdirectory(reedsolomon)
if(NOT (INCLUDE_FEC_CLIENT OR INCLUDE_FEC_SERVER))
    return()
endif()

# Keep the C++ codec independent of the runtime's C-only precompiled headers.
add_library(FecBlocks STATIC src/codec.cc src/receiver.cc)
target_link_libraries(FecBlocks PRIVATE FecCodec waterwall_runtime_options)

add_library(FecCommon STATIC src/settings.c src/wire.c src/tunnel.c)
target_include_directories(FecCommon PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(FecCommon PUBLIC ww PRIVATE FecBlocks)
if(NOT APPLE)
    target_precompile_headers(FecCommon REUSE_FROM ww)
endif()
