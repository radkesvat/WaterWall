add_library(FecServer STATIC
    instance/create.c
    instance/node.c
)
target_include_directories(FecServer PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(FecServer PUBLIC ww PRIVATE FecCommon)
if(NOT APPLE)
    target_precompile_headers(FecServer REUSE_FROM ww)
endif()
