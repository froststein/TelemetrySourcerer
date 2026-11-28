cmake_minimum_required(VERSION 3.21)
project(TelemetrySourcerer VERSION 0.12.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
# Keep downloaded executables independent of a separately installed VC runtime.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

include(CTest)

add_library(telemetry_options INTERFACE)
target_include_directories(telemetry_options INTERFACE
    "${CMAKE_CURRENT_SOURCE_DIR}/TelemetrySourcerer")
target_compile_features(telemetry_options INTERFACE cxx_std_17)
if(MSVC)
    target_compile_options(telemetry_options INTERFACE
        $<$<COMPILE_LANGUAGE:CXX>:/W4>
        $<$<COMPILE_LANGUAGE:CXX>:/permissive->
        $<$<COMPILE_LANGUAGE:CXX>:/EHsc>
        $<$<COMPILE_LANGUAGE:CXX>:/utf-8>)
else()
    target_compile_options(telemetry_options INTERFACE -Wall -Wextra -Wpedantic)
endif()
if(WIN32)
    target_compile_definitions(telemetry_options INTERFACE
        UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX
        WINVER=0x0A00 _WIN32_WINNT=0x0A00)
endif()

add_library(telemetry_core STATIC
    TelemetrySourcerer/Diagnostics.cpp
    TelemetrySourcerer/PeImage.cpp)
target_link_libraries(telemetry_core PUBLIC telemetry_options)

if(WIN32)
    if(NOT MSVC)
        message(FATAL_ERROR "Windows applications require Visual Studio 2022 with the v143 toolset.")
    endif()
    if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
        message(FATAL_ERROR "Windows applications require an x64 build. Configure with -A x64.")
    endif()
    if(CMAKE_GENERATOR_PLATFORM AND NOT CMAKE_GENERATOR_PLATFORM MATCHES "^[xX]64(,.*)?$")
        message(FATAL_ERROR "Only Windows x64 application builds are supported.")
    endif()
    enable_language(RC)

    add_library(telemetry_collectors STATIC
        TelemetrySourcerer/UmETW.cpp
        TelemetrySourcerer/UmHooks.cpp
        TelemetrySourcerer/Inventory.cpp)
    target_link_libraries(telemetry_collectors PUBLIC telemetry_core
        advapi32 tdh ole32 psapi fltlib)

    add_executable(TelemetrySourcerer WIN32
        TelemetrySourcerer/TelemetrySourcerer.cpp
        TelemetrySourcerer/TelemetrySourcerer.rc
        TelemetrySourcerer/app.manifest)
    target_link_libraries(TelemetrySourcerer PRIVATE telemetry_collectors
        comctl32 comdlg32 user32 gdi32)

    add_executable(TelemetrySourcerer-cli
        TelemetrySourcerer/Cli.cpp
        TelemetrySourcerer/TelemetrySourcerer.rc
        TelemetrySourcerer/app.manifest)
    target_compile_definitions(TelemetrySourcerer-cli PRIVATE TS_CLI)
    target_link_libraries(TelemetrySourcerer-cli PRIVATE telemetry_collectors)
else()
    message(STATUS "Non-Windows host: building portable parser and serialization tests only.")
endif()

if(BUILD_TESTING)
    foreach(test_name IN ITEMS DiagnosticsTests EtwTests InventoryTests PeImageTests)
        if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/${test_name}.cpp")
            add_executable(${test_name} "tests/${test_name}.cpp")
            target_link_libraries(${test_name} PRIVATE telemetry_core)
            # Test fixtures use assert(); keep those checks active in Release too.
            if(MSVC)
                target_compile_options(${test_name} PRIVATE /UNDEBUG)
            else()
                target_compile_options(${test_name} PRIVATE -UNDEBUG)
            endif()
            add_test(NAME ${test_name} COMMAND ${test_name})
            set_tests_properties(${test_name} PROPERTIES TIMEOUT 30)
        else()
            message(FATAL_ERROR "Missing expected portable test: tests/${test_name}.cpp")
        endif()
    endforeach()
endif()
