# Registers at a trace position (cpu_view) and playback of whole traces: the reader plus a standalone Unicorn CPU, without windows-emulator.
file(GLOB_RECURSE SRC_FILES CONFIGURE_DEPENDS
  *.cpp
  *.hpp
)

list(SORT SRC_FILES)

add_library(windows-ttd-view STATIC ${SRC_FILES})

sogen_assign_source_group(${SRC_FILES})

target_link_libraries(windows-ttd-view PUBLIC
  windows-ttd-reader
  emulator
)

if(SOGEN_ENABLE_UNICORN)
  target_link_libraries(windows-ttd-view PRIVATE unicorn-emulator)
elseif(MSVC)
  # Without Unicorn, creating the CPU always throws and the code after it is unreachable.
  target_compile_options(windows-ttd-view PRIVATE /wd4702)
endif()

target_include_directories(windows-ttd-view INTERFACE "${CMAKE_CURRENT_LIST_DIR}")

sogen_strip_target(windows-ttd-view)
