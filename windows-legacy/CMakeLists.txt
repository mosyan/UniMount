cmake_minimum_required(VERSION 3.16)
project(UniMountLegacy VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(WIN32)
    add_compile_definitions(_WIN32_WINNT=0x0501 WINVER=0x0501 _CRT_SECURE_NO_WARNINGS)
    if(MSVC)
        set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
        add_compile_options(/W3 /O2)
    else()
        # MinGW-w64 static runtime so binaries run on fresh Windows XP SP3 without DLLs!
        add_compile_options(-O2 -Wall)
        add_link_options(-static -static-libgcc -static-libstdc++)
    endif()
endif()

add_library(unimount_legacy_core STATIC
    src/core/magic.cpp
    src/core/superblock.cpp
    src/core/naming.cpp
    src/core/config.cpp
    src/core/win32_disk.cpp
    src/core/engines.cpp
    src/core/operations.cpp
)
target_include_directories(unimount_legacy_core PUBLIC src/core)

if(WIN32)
    target_link_libraries(unimount_legacy_core PUBLIC advapi32 shell32)
endif()

# 1. Privileged Windows NT 5.1+ Service (`unimountd.exe`)
add_executable(unimountd src/service/unimountd.cpp)
target_link_libraries(unimountd PRIVATE unimount_legacy_core)
if(WIN32)
    target_link_libraries(unimountd PRIVATE ws2_32 advapi32)
endif()

# 2. Official Console CLI (`unimount-cli.exe` -> installed as `bin\unimount.exe` to avoid NTFS collision with `UniMount.exe`)
add_executable(unimount-cli src/cli/unimount_cli.cpp)
target_link_libraries(unimount-cli PRIVATE unimount_legacy_core)
if(WIN32)
    target_link_libraries(unimount-cli PRIVATE ws2_32)
endif()

# 3. Pure Native Win32 5-Tab GUI + System Tray (`UniMount.exe`)
if(WIN32)
    add_executable(UniMount WIN32 src/gui/unimount_gui.cpp src/gui/resource.rc)
    target_link_libraries(UniMount PRIVATE unimount_legacy_core ws2_32 comctl32 comdlg32 shell32 user32 gdi32)
endif()

# 4. Automated Core Unit Tests (runs on both Windows and Linux!)
enable_testing()
add_executable(test_legacy_core tests/test_legacy_core.cpp)
target_link_libraries(test_legacy_core PRIVATE unimount_legacy_core)
add_test(NAME LegacyCoreUnitTests COMMAND test_legacy_core)

