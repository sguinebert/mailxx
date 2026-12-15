cmake_minimum_required (VERSION 3.28)

project(mailxx VERSION 1.0.0 LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

# Keep the existing install overrides. Defaults must also work with --prefix.
if(NOT LIB_INSTALL_DIR)
    set(LIB_INSTALL_DIR "${CMAKE_INSTALL_LIBDIR}")
    if(LIB_SUFFIX)
        set(LIB_INSTALL_DIR "lib${LIB_SUFFIX}")
    endif()
endif()
if(NOT INCLUDE_INSTALL_DIR)
    set(INCLUDE_INSTALL_DIR "${CMAKE_INSTALL_INCLUDEDIR}")
endif()
if(NOT SHARE_INSTALL_DIR)
    set(SHARE_INSTALL_DIR "${CMAKE_INSTALL_DATADIR}")
endif()

# options for mailxx to control how the project is built.
option(mailxx_BUILD_DOCUMENTATION "Turn on to build doxygen based documentation." ${PROJECT_IS_TOP_LEVEL})
option(mailxx_BUILD_EXAMPLES "Turn on to build examples." ${PROJECT_IS_TOP_LEVEL})
option(mailxx_BUILD_TESTS "Turn on to build the tests." ${PROJECT_IS_TOP_LEVEL})
option(mailxx_DYN_LINK_TESTS "Turn on to dynamically link the tests." OFF)
option(mailxx_BUILD_MODULES "Turn on to build C++20 modules (EXPERIMENTAL, requires CMake 3.28+)." OFF)
option(mailxx_BUILD_REALWORLD_CLI "Turn on to build the CLI11-based real-world validation tool." OFF)
option(mailxx_BUILD_LAB_RECIPES "Turn on to build the opt-in Postfix and Dovecot lab recipes. They are not registered with ctest." OFF)

# add a dependent option to build latex documentation or not.
include(CMakeDependentOption)
cmake_dependent_option(mailxx_BUILD_LATEX_DOCUMENTATION "Build latex docs" ON "mailxx_BUILD_DOCUMENTATION" ON)

if(WIN32)
    set(Boost_USE_STATIC_LIBS ON)
endif(WIN32)

# handle documentation
if(${mailxx_BUILD_DOCUMENTATION})
    find_package(Doxygen COMPONENTS doxygen OPTIONAL_COMPONENTS dot)
    if(DOXYGEN_FOUND)
        set(DOXYGEN_OUTPUT_DIRECTORY ${PROJECT_BINARY_DIR}/docs/mailxx)
        set(DOXYGEN_GENERATE_LATEX ${mailxx_BUILD_LATEX_DOCUMENTATION})
        set(DOXYGEN_OUTPUT_PATH ${DOCOUTDIR})

        doxygen_add_docs(docs ${PROJECT_SOURCE_DIR}/include ALL WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR})
    else(DOXYGEN_FOUND)
        message(STATUS "doxygen was not found, documentation will not be built")
    endif(DOXYGEN_FOUND)
endif(${mailxx_BUILD_DOCUMENTATION})

add_library(mailxx INTERFACE)
add_library(mailxx::mailxx ALIAS mailxx)

target_compile_features(${PROJECT_NAME} INTERFACE cxx_std_23)
target_compile_definitions(${PROJECT_NAME} INTERFACE MAILXX_STATIC_DEFINE)

target_include_directories(${PROJECT_NAME} INTERFACE
    "$<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>"
    "$<INSTALL_INTERFACE:${INCLUDE_INSTALL_DIR}>"
)

find_package(Boost CONFIG REQUIRED COMPONENTS regex)
find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)
target_link_libraries(mailxx INTERFACE Boost::regex Threads::Threads OpenSSL::SSL OpenSSL::Crypto)

set(mailxx_pc_requires "openssl")
set(mailxx_pc_cflags "-DMAILXX_STATIC_DEFINE")
set(mailxx_pc_libs "")
get_target_property(_mailxx_regex_type Boost::regex TYPE)
if(NOT _mailxx_regex_type STREQUAL "INTERFACE_LIBRARY")
    set(mailxx_pc_libs "-lboost_regex")
endif()
if(UNIX)
    string(APPEND mailxx_pc_libs " -pthread")
endif()
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(MAILXX_URING REQUIRED IMPORTED_TARGET liburing)
    target_link_libraries(mailxx INTERFACE PkgConfig::MAILXX_URING)
    target_compile_definitions(mailxx INTERFACE BOOST_ASIO_HAS_IO_URING=1 ASIO_HAS_IO_URING=1)
    string(APPEND mailxx_pc_requires " liburing")
    string(APPEND mailxx_pc_cflags " -DBOOST_ASIO_HAS_IO_URING=1 -DASIO_HAS_IO_URING=1")
endif()

find_package(ZLIB QUIET)
if(ZLIB_FOUND)
    target_compile_definitions(mailxx INTERFACE MAILXX_HAS_ZLIB)
    target_link_libraries(mailxx INTERFACE ZLIB::ZLIB)
    string(APPEND mailxx_pc_requires " zlib")
    string(APPEND mailxx_pc_cflags " -DMAILXX_HAS_ZLIB")
endif()

if(MINGW)
    target_link_libraries(mailxx INTERFACE ws2_32 mswsock)
    target_compile_options(mailxx INTERFACE -Wa,-mbig-obj)
    string(APPEND mailxx_pc_libs " -lws2_32 -lmswsock")
    string(APPEND mailxx_pc_cflags " -Wa,-mbig-obj")
endif()

# Resolve relative include paths from the .pc file at its installed location.
if(IS_ABSOLUTE "${INCLUDE_INSTALL_DIR}")
    set(includedir "${INCLUDE_INSTALL_DIR}")
elseif(IS_ABSOLUTE "${LIB_INSTALL_DIR}")
    set(includedir "${CMAKE_INSTALL_PREFIX}/${INCLUDE_INSTALL_DIR}")
else()
    file(RELATIVE_PATH _mailxx_inc "/${LIB_INSTALL_DIR}/pkgconfig" "/${INCLUDE_INSTALL_DIR}")
    set(includedir "\${pcfiledir}/${_mailxx_inc}")
endif()

configure_file(mailxx.pc.in mailxx.pc @ONLY)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/mailxx.pc" DESTINATION "${LIB_INSTALL_DIR}/pkgconfig")
configure_file(include/version.hpp.in version.hpp @ONLY)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/version.hpp" DESTINATION "${INCLUDE_INSTALL_DIR}/mailxx")
install(DIRECTORY include/mailxx DESTINATION "${INCLUDE_INSTALL_DIR}")
install(TARGETS mailxx EXPORT mailxx-export)

export(
    EXPORT ${PROJECT_NAME}-export
    NAMESPACE ${PROJECT_NAME}::
    FILE ${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}-targets.cmake
)

install(EXPORT ${PROJECT_NAME}-export
    NAMESPACE ${PROJECT_NAME}::
    FILE ${PROJECT_NAME}-targets.cmake
    DESTINATION ${LIB_INSTALL_DIR}/cmake/${PROJECT_NAME}/
)

# Config and version
configure_package_config_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/${PROJECT_NAME}-config.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}-config.cmake
    INSTALL_DESTINATION ${LIB_INSTALL_DIR}/cmake/${PROJECT_NAME}/
)

write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}-config-version.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY AnyNewerVersion
)

install(FILES ${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}-config.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}-config-version.cmake
    DESTINATION ${LIB_INSTALL_DIR}/cmake/${PROJECT_NAME}
)

# optionally build examples
if(${mailxx_BUILD_EXAMPLES})
    add_subdirectory(examples)
    file(GLOB PNGS "${PROJECT_SOURCE_DIR}/examples/*.png")
    install(FILES ${PNGS} DESTINATION "${SHARE_INSTALL_DIR}/${PROJECT_NAME}/examples/")
endif(${mailxx_BUILD_EXAMPLES})

if(${mailxx_BUILD_TESTS})
    enable_testing()
    add_subdirectory(test)
    file(GLOB PNGS "${PROJECT_SOURCE_DIR}/test/aleph0.png")
    install(FILES ${PNGS} DESTINATION "${SHARE_INSTALL_DIR}/${PROJECT_NAME}/test/")
    file(GLOB TXTS "${PROJECT_SOURCE_DIR}/test/cv.txt")
    install(FILES ${TXTS} DESTINATION "${SHARE_INSTALL_DIR}/${PROJECT_NAME}/test/")
endif(${mailxx_BUILD_TESTS})

if(${mailxx_BUILD_REALWORLD_CLI} OR ${mailxx_BUILD_LAB_RECIPES})
    add_subdirectory(tools)
endif()

# optionally build C++20 modules (EXPERIMENTAL)
if(${mailxx_BUILD_MODULES})
    if(CMAKE_VERSION VERSION_LESS "3.28")
        message(WARNING "C++20 modules require CMake 3.28+. Skipping modules build.")
    else()
        add_subdirectory(modules)
    endif()
endif(${mailxx_BUILD_MODULES})
