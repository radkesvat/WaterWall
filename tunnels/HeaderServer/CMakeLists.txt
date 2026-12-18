add_library(HeaderServer STATIC
                    instance/create.c
                    instance/api.c
                    instance/node.c
                    common/helpers.c
                    common/line_state.c
                    upstream/init.c
                    upstream/fin.c
                    upstream/payload.c
                    upstream/pause.c
                    upstream/resume.c
                    downstream/fin.c
)

target_include_directories(HeaderServer PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(HeaderServer PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include/HeaderServer)

target_link_libraries(HeaderServer ww NextInitGate)
if(NOT APPLE)
    target_precompile_headers(HeaderServer REUSE_FROM ww)
endif()
