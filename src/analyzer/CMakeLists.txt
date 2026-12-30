add_executable(analyzer main.cpp)

if(WIN)
  target_sources(analyzer PRIVATE resource.rc)
endif()

sogen_assign_source_group(main.cpp)

target_link_libraries(analyzer PRIVATE windows-analyzer linux-analyzer macos-analyzer sogen-version)

set_property(GLOBAL PROPERTY VS_STARTUP_PROJECT analyzer)

sogen_enable_long_paths(analyzer)
sogen_strip_target(analyzer)
sogen_sign_fex_host(analyzer HYPERVISOR)

if(UNIX)
  add_test(NAME native-posix-ttd-test
           COMMAND "${PYTHON3_EXE}" "${PROJECT_SOURCE_DIR}/test/native_posix_ttd_test.py"
                   "$<TARGET_FILE:analyzer>"
                   "$<TARGET_FILE:ttd-inspect>"
                   "${PROJECT_SOURCE_DIR}/deps/sogen-linux-files/test/linux/exit42")
endif()
