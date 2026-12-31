add_library(ConnectionStripeClient STATIC
  instance/create.c
  instance/node.c
)
target_include_directories(ConnectionStripeClient PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(ConnectionStripeClient PRIVATE ww ConnectionStripeCommon)
if(NOT APPLE)
  target_precompile_headers(ConnectionStripeClient REUSE_FROM ww)
endif()
