cmake_minimum_required(VERSION 3.20)
project(Chimera LANGUAGES CXX ASM_MASM)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT WIN32)
    message(FATAL_ERROR "Chimera targets Windows only.")
endif()

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

set(SOURCES
    src/main.cpp
    src/utils.cpp
    src/amsi.cpp
    src/etw.cpp
    src/unhook.cpp
    src/syscalls.cpp
    src/hollowing.cpp
    src/reflective.cpp
    src/ghosting.cpp
    src/ppid_spoof.cpp
    src/module_stomp.cpp
    src/sleep_obf.cpp
    src/stack_spoof.cpp
    src/heavens_gate.cpp
)

if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    enable_language(ASM_MASM)
    list(APPEND SOURCES src/syscall_stub.asm)
endif()

add_executable(chimera ${SOURCES})

target_include_directories(chimera PRIVATE src)

target_link_libraries(chimera PRIVATE
    ntdll
    advapi32
    kernel32
    user32
)

target_compile_definitions(chimera PRIVATE
    WIN32_LEAN_AND_MEAN
    _WIN32_WINNT=0x0A00
    NOMINMAX
    UNICODE
    _UNICODE
)

if(MSVC)
    # Gate C++ flags to CXX sources so MASM doesn't choke on /permissive- etc.
    target_compile_options(chimera PRIVATE
        $<$<COMPILE_LANGUAGE:CXX>:/W4>
        $<$<COMPILE_LANGUAGE:CXX>:/permissive->
        $<$<COMPILE_LANGUAGE:CXX>:/Zc:__cplusplus>
    )
    target_link_options(chimera PRIVATE /DYNAMICBASE /NXCOMPAT)
endif()
