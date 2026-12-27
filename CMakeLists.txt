cmake_minimum_required(VERSION 3.22)
project(DLS2027LocalSandbox VERSION 2027.1.0 LANGUAGES C CXX OBJC OBJCXX)

if(APPLE)
    set(CMAKE_OSX_SYSROOT iphoneos CACHE STRING "iOS SDK sysroot" FORCE)
    set(CMAKE_OSX_ARCHITECTURES "arm64" CACHE STRING "Target iOS architecture" FORCE)
    set(CMAKE_OSX_DEPLOYMENT_TARGET "15.0" CACHE STRING "Minimum iOS version" FORCE)
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)

add_library(LocalSandbox SHARED
    src/SandboxDatabase.cpp
    src/SandboxOverlay.mm
    src/SandboxBootstrap.mm
)

target_include_directories(LocalSandbox PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party
)

target_compile_definitions(LocalSandbox PRIVATE
    CPPHTTPLIB_THREAD_POOL_COUNT=4
    JSON_USE_IMPLICIT_CONVERSIONS=1
)

target_compile_options(LocalSandbox PRIVATE
    -O2
    -Wall
    -Wextra
    -Wno-unused-parameter
    -Wno-deprecated-declarations
    $<$<COMPILE_LANGUAGE:CXX,OBJCXX>:-fexceptions>
    $<$<COMPILE_LANGUAGE:OBJC,OBJCXX>:-fobjc-arc>
)

set_target_properties(LocalSandbox PROPERTIES
    OUTPUT_NAME "LocalSandbox"
    PREFIX "lib"
    SUFFIX ".dylib"
    INSTALL_NAME_DIR "@rpath"
    BUILD_WITH_INSTALL_RPATH TRUE
    INSTALL_RPATH "@executable_path/Frameworks;@loader_path"
)

if(APPLE)
    find_library(SQLITE3_LIBRARY sqlite3 REQUIRED)
    find_library(ZLIB_LIBRARY z REQUIRED)
    target_link_libraries(LocalSandbox PRIVATE
        ${SQLITE3_LIBRARY}
        ${ZLIB_LIBRARY}
        "-framework Foundation"
        "-framework UIKit"
        "-framework Security"
        "-framework CFNetwork"
        "-framework CoreGraphics"
        "-framework QuartzCore"
    )
else()
    find_package(SQLite3 REQUIRED)
    find_package(ZLIB REQUIRED)
    target_link_libraries(LocalSandbox PRIVATE SQLite::SQLite3 ZLIB::ZLIB)
endif()
