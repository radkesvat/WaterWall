add_library(ConnectionStripeServer STATIC
  instance/create.c
  instance/node.c
  downstream/est.c
)
target_include_directories(ConnectionStripeServer PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(ConnectionStripeServer PRIVATE ww ConnectionStripeCommon)
if(NOT APPLE)
  target_precompile_headers(ConnectionStripeServer REUSE_FROM ww)
endif()
