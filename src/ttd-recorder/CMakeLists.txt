file(GLOB SRC_FILES CONFIGURE_DEPENDS
  *.cpp
  *.hpp
)

list(SORT SRC_FILES)

add_library(ttd-recorder STATIC ${SRC_FILES})

sogen_assign_source_group(${SRC_FILES})

target_link_libraries(ttd-recorder PUBLIC
  emulator
  windows-ttd-reader
)

target_link_libraries(ttd-recorder PRIVATE
  disassembler
)

target_include_directories(ttd-recorder INTERFACE "${CMAKE_CURRENT_LIST_DIR}")

sogen_strip_target(ttd-recorder)
