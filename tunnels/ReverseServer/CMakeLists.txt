
add_library(ReverseServer STATIC
                    instance/create.c
                    instance/destroy.c
                    instance/api.c
                    instance/node.c
                    common/activation.c
                    common/close_drain.c
                    common/flow_control.c
                    common/line_state.c
                    common/matching.c
                    common/pair.c
                    common/waitlist.c
                    upstream/init.c
                    upstream/fin.c
                    upstream/payload.c
                    upstream/pause.c
                    upstream/resume.c
                    downstream/init.c
                    downstream/fin.c
                    downstream/payload.c
                    downstream/pause.c
                    downstream/resume.c
                    downstream/est.c
  
)

target_include_directories(ReverseServer PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../ReverseClient/include
)

target_include_directories(ReverseServer PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(ReverseServer PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include/ReverseServer)

target_link_libraries(ReverseServer PRIVATE ww ReverseClient)
if(NOT APPLE)
    target_precompile_headers(ReverseServer REUSE_FROM ww)
endif()
