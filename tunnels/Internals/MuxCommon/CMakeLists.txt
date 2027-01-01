add_library(MuxCommon STATIC
    src/mux_child_flow.c
    src/mux_deferred_close.c
    src/mux_flow.c
    src/mux_line.c
    src/mux_memory.c
    src/mux_pressure.c
    src/mux_settings.c
    src/mux_wire.c

    src/reactive/encode.c
    src/reactive/pressure.c
    src/reactive/output.c
    src/reactive/receive.c
    src/reactive/retention.c
    src/reactive/writer.c

    src/credit/clock.c
    src/credit/detached.c
    src/credit/ledger.c
    src/credit/packed.c
    src/credit/parent.c
    src/credit/wire.c
)

target_include_directories(MuxCommon PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(MuxCommon PRIVATE ww)

if(NOT APPLE)
    target_precompile_headers(MuxCommon REUSE_FROM ww)
endif()
