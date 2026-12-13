add_library(FecClient STATIC
    instance/create.c
    instance/node.c
)
target_include_directories(FecClient PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(FecClient PUBLIC ww PRIVATE FecCommon)
if(NOT APPLE)
    target_precompile_headers(FecClient REUSE_FROM ww)
endif()
