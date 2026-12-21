# RSCDLCEnabler+TooManyCoresFix

 RS 2014 CDLC Enabler DLL with added limit to the max used core (for 13900K and other high core count CPUs)
 
 As per PoizenJam & Bananaisu's suggestions to limit the core via SetProcessAffinityMask

# Linux Build Instructions

You can cross-compile the 32-bit `D3DX9_42.dll` natively on Linux using **LLVM (`clang-cl` + `lld-link`)** and **`xwin`** without setting up a Windows virtual machine.

## 1. Install Dependencies

Install `clang`, `lld`, `cmake`, and `cargo` (or download a prebuilt `xwin` binary from [Jake-Shadle/xwin](https://github.com)):

```bash
# Arch / CachyOS
sudo pacman -S clang lld cmake cargo

# Debian / Ubuntu
sudo apt install clang lld cmake cargo

# Fedora
sudo dnf install clang lld cmake cargo
```

Install `xwin` using Cargo:

```bash
rustup default stable
cargo install xwin
```

## 2. Fetch the 32-bit Windows SDK & CRT

Download and unpack the 32-bit (`x86`) Microsoft CRT and Windows SDK headers/libraries into `~/.local/share/xwin` (Rocksmith 2014 is a 32-bit executable, so `--arch x86` is required):

```bash
~/.cargo/bin/xwin --accept-license --arch x86 splat --output ~/.local/share/xwin
```

*(Note: If you have `xwin` unpacked elsewhere, override the path during CMake configuration using `-DXWIN_DIR=/path/to/xwin` if supported, or update `XWIN_DIR` in `clang-cl-x86.cmake`.)*

## 3. Configure and Build

From the root of the repository, configure CMake using the `clang-cl-x86.cmake` toolchain file and build the Release DLL:

```bash
cmake -B build-clang -DCMAKE_TOOLCHAIN_FILE=clang-cl-x86.cmake -DCMAKE_BUILD_TYPE=Release
cmake --build build-clang
```

Once complete, the compiled DLL will be located at `build-clang/D3DX9_42.dll`. Copy it directly into your `Rocksmith2014` installation directory.

## Alternative: MinGW-w64 (Currently Unsupported)

An experimental MinGW toolchain file (`mingw-w64-i686.cmake`) is included in the repository for reference, but **building with MinGW-w64 is currently not working** due to MSVC-specific inline assembly (`__asm` blocks and `__declspec(naked)` proxy stubs in `d3dx9_42.cpp`). Use the `clang-cl` + `xwin` workflow above instead.

cmake -B build --toolchain ming-w64-i686.cmake -DCMAKE_BUILD_TYPE=Release

cmake -B build-clang -DCMAKE_TOOLCHAIN_FILE=clang-cl-x86.cmake -DCMAKE_BUILD_TYPE=Release
cmake --build build-clang

## Changelog
### 1.1. 
Generic bug fix
### 1.2. 
Linux build support
