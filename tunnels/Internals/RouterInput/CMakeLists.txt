add_library(RouterInput STATIC src/router_input.c)

target_include_directories(RouterInput PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(RouterInput PRIVATE ww)

if(NOT APPLE)
    target_precompile_headers(RouterInput REUSE_FROM ww)
endif()
