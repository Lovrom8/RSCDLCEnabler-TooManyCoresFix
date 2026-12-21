set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR x86)

if(NOT DEFINED XWIN_DIR)
    if(DEFINED ENV{XWIN_DIR})
        set(XWIN_DIR "$ENV{XWIN_DIR}")
    else()
        set(XWIN_DIR "$ENV{HOME}/.local/share/xwin")
    endif()
endif()
set(XWIN_DIR "${XWIN_DIR}" CACHE PATH "Path to unpacked xwin directory")

if(NOT EXISTS "${XWIN_DIR}/crt" OR NOT EXISTS "${XWIN_DIR}/sdk")
    message(FATAL_ERROR "xwin CRT/SDK not found at '${XWIN_DIR}'. Run 'xwin --accept-license --arch x86 splat --output \"${XWIN_DIR}\"' or pass -DXWIN_DIR=/path/to/xwin.")
endif()

set(CMAKE_C_COMPILER clang-cl)
set(CMAKE_CXX_COMPILER clang-cl)
set(CMAKE_LINKER lld-link)

# Use Release CRT (msvcrt.lib) during CMake's compiler check since xwin excludes debug libs by default
set(CMAKE_TRY_COMPILE_CONFIGURATION Release)

set(COMMON_FLAGS "--target=i686-pc-windows-msvc -fms-compatibility -fms-extensions /vctoolsdir \"${XWIN_DIR}/crt\" /winsdkdir \"${XWIN_DIR}/sdk\"")

set(CMAKE_C_FLAGS_INIT "${COMMON_FLAGS}")
set(CMAKE_CXX_FLAGS_INIT "${COMMON_FLAGS}")

set(LINKER_FLAGS "/MANIFEST:NO /vctoolsdir:\"${XWIN_DIR}/crt\" /winsdkdir:\"${XWIN_DIR}/sdk\"")
set(CMAKE_EXE_LINKER_FLAGS_INIT "${LINKER_FLAGS}")
set(CMAKE_SHARED_LINKER_FLAGS_INIT "${LINKER_FLAGS}")

