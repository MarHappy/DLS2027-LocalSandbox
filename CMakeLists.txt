cmake_minimum_required(VERSION 3.20)

if(APPLE AND CMAKE_SYSTEM_NAME STREQUAL "iOS")
    if(NOT CMAKE_OSX_SYSROOT OR CMAKE_OSX_SYSROOT STREQUAL "iphoneos")
        execute_process(
            COMMAND xcrun --sdk iphoneos --show-sdk-path
            OUTPUT_VARIABLE RESOLVED_IOS_SDK_PATH
            OUTPUT_STRIP_TRAILING_WHITESPACE
            RESULT_VARIABLE XCRUN_SDK_RESULT
        )
        if(XCRUN_SDK_RESULT EQUAL 0 AND EXISTS "${RESOLVED_IOS_SDK_PATH}")
            set(CMAKE_OSX_SYSROOT "${RESOLVED_IOS_SDK_PATH}" CACHE PATH "iOS SDK sysroot" FORCE)
        endif()
    endif()
    set(CMAKE_OSX_ARCHITECTURES "arm64" CACHE STRING "Target iOS architecture" FORCE)
    set(CMAKE_OSX_DEPLOYMENT_TARGET "15.0" CACHE STRING "Minimum iOS deployment target" FORCE)
    set(CMAKE_FIND_ROOT_PATH "${CMAKE_OSX_SYSROOT}")
    set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
    set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
    set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
    set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
endif()

project(FCMobileLocalSandbox LANGUAGES C CXX OBJC OBJCXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(FCM_SOURCES
    src/FCMobileBootstrap.mm
    src/FCMobileCompatAndUnlock.mm
    src/FCMobileOverlay.mm
)

add_library(FCMobileSandbox SHARED ${FCM_SOURCES})

target_include_directories(FCMobileSandbox PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
)
target_include_directories(FCMobileSandbox SYSTEM PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party"
)

target_compile_definitions(FCMobileSandbox PRIVATE
    JSON_USE_IMPLICIT_CONVERSIONS=1
    CPPHTTPLIB_ZLIB_SUPPORT=1
    CPPHTTPLIB_USE_POLL=1
    CPPHTTPLIB_THREAD_POOL_COUNT=32
    CPPHTTPLIB_LISTEN_BACKLOG=128
)

target_compile_options(FCMobileSandbox PRIVATE
    -fobjc-arc
    -fvisibility=hidden
    -Wall
    -Wextra
    -Wno-unused-parameter
    -Wno-deprecated-declarations
)

find_library(SQLITE3_LIBRARY sqlite3 REQUIRED)
find_library(ZLIB_LIBRARY z REQUIRED)

target_link_libraries(FCMobileSandbox PRIVATE
    ${SQLITE3_LIBRARY}
    ${ZLIB_LIBRARY}
    "-framework Foundation"
    "-framework UIKit"
    "-framework Security"
    "-framework QuartzCore"
    "-framework CoreGraphics"
)

set_target_properties(FCMobileSandbox PROPERTIES
    OUTPUT_NAME "FCMobileSandbox"
    PREFIX "lib"
    SUFFIX ".dylib"
    MACOSX_RPATH TRUE
    INSTALL_NAME_DIR "@rpath"
    BUILD_WITH_INSTALL_RPATH TRUE
    INSTALL_RPATH "@executable_path/Frameworks;@loader_path/Frameworks"
)
