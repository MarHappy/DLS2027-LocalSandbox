cmake_minimum_required(VERSION 3.22)

if(APPLE)
    if(NOT CMAKE_OSX_SYSROOT OR CMAKE_OSX_SYSROOT STREQUAL "iphoneos" OR NOT EXISTS "${CMAKE_OSX_SYSROOT}")
        execute_process(
            COMMAND xcrun --sdk iphoneos --show-sdk-path
            OUTPUT_VARIABLE _RESOLVED_IOS_SDK_PATH
            OUTPUT_STRIP_TRAILING_WHITESPACE
        )
        if(_RESOLVED_IOS_SDK_PATH AND EXISTS "${_RESOLVED_IOS_SDK_PATH}")
            set(CMAKE_OSX_SYSROOT "${_RESOLVED_IOS_SDK_PATH}" CACHE PATH "iOS SDK sysroot path" FORCE)
        endif()
    endif()
    set(CMAKE_OSX_ARCHITECTURES "arm64" CACHE STRING "Target iOS architecture")
    set(CMAKE_OSX_DEPLOYMENT_TARGET "15.0" CACHE STRING "Minimum iOS version")
endif()

project(DLS2027LocalSandbox VERSION 2027.1.1 LANGUAGES C CXX OBJC OBJCXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)

add_library(LocalSandbox SHARED
    src/SandboxDatabase.cpp
    src/SandboxAssetDelivery.mm
    src/SandboxEntitlementsCompat.mm
    src/DLS27MultiplayerEngine.mm
    src/SandboxOverlay.mm
    src/SandboxBootstrap.mm
)

# Use strict MRC (-fno-objc-arc) for runtime swizzling layer so Clang never inserts implicit
# objc_retain/objc_release on BOOL or C++ pointer parameters passed through ObjC selectors.
set_source_files_properties(src/SandboxEntitlementsCompat.mm PROPERTIES COMPILE_FLAGS "-fno-objc-arc")
set_source_files_properties(src/SandboxAssetDelivery.mm src/DLS27MultiplayerEngine.mm src/SandboxOverlay.mm src/SandboxBootstrap.mm PROPERTIES COMPILE_FLAGS "-fobjc-arc")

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
