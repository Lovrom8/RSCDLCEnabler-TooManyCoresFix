# Experimental toolchain file for 32-bit MinGW-w64 (i686).
# NOTE: Building with MinGW-w64 is currently unsupported because d3dx9_42.cpp relies on
# MSVC-specific inline assembly (__asm { ... } blocks and __declspec(naked) proxy stubs).
# Use clang-cl-x86.cmake with xwin instead.

set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR i686)

set(CMAKE_C_COMPILER i686-w64-mingw32-gcc)
set(CMAKE_CXX_COMPILER i686-w64-mingw32-g++)
set(CMAKE_RC_COMPILER i686-w64-mingw32-windres)

set(CMAKE_FIND_ROOT_PATH /usr/i686-w64-mingw32)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
