
add_library(Template STATIC
    instance/node.c
    instance/create.c
)

target_include_directories(Template PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(Template ww)
if(NOT APPLE)
    target_precompile_headers(Template REUSE_FROM ww)
endif()
