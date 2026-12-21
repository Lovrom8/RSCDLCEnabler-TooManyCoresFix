cmake_minimum_required(VERSION 3.16)
project(D3DX9_42 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(DLL_SOURCES
    "${CMAKE_CURRENT_SOURCE_DIR}/RSCDLCEnabler/d3dx9_42.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/RSCDLCEnabler/dllmain.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/RSCDLCEnabler/DualLogger.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/RSCDLCEnabler/MemUtil.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/RSCDLCEnabler/Util.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/RSCDLCEnabler/VirtualMemory.cpp"
)

set(DLL_DEFS "${CMAKE_CURRENT_SOURCE_DIR}/RSCDLCEnabler/d3dx9_42.def")

add_library(D3DX9_42 SHARED ${DLL_SOURCES} ${DLL_DEFS})

target_include_directories(D3DX9_42 PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/RSCDLCEnabler")
target_link_libraries(D3DX9_42 PRIVATE ntdll)

target_compile_definitions(D3DX9_42 PRIVATE
    WIN32
    NDEBUG
    _WINDOWS
    _USRDLL
    UNICODE
    _UNICODE
)

set_target_properties(D3DX9_42 PROPERTIES
    PREFIX ""
    OUTPUT_NAME "D3DX9_42"
    SUFFIX ".dll"
)

# MSVC and clang-cl (Static CRT /MT avoids external MSVC runtime DLL dependencies in Proton)
if(MSVC)
    target_compile_options(D3DX9_42 PRIVATE /O2 /MT /EHsc)
    if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        target_compile_options(D3DX9_42 PRIVATE -Wno-microsoft-cast)
    endif()
endif()

# Experimental: MinGW-w64 is currently unsupported due to MSVC-specific __asm { ... } blocks
# and __declspec(naked) proxy stubs in d3dx9_42.cpp.
if(MINGW)
    target_compile_options(D3DX9_42 PRIVATE
        -O2
        -m32
        -include memory
    )
    target_link_options(D3DX9_42 PRIVATE
        -m32
        -static-libgcc
        -static-libstdc++
        -Wl,--enable-stdcall-fixup
        -Wl,--kill-at
    )
endif()
