# Host build of the amateur-mode unit tests without PlatformIO.
# Same sources as [env:native_ham] in platformio.ini, with real SHA-256
# (rweather Crypto) and googletest 1.17.0 fetched from GitHub.
#
#   cmake -S test/ham_cmake -B build/ham && cmake --build build/ham -j && ctest --test-dir build/ham --output-on-failure
cmake_minimum_required(VERSION 3.16)
project(meshcore_ham_tests CXX C)
set(CMAKE_CXX_STANDARD 17)

include(FetchContent)
FetchContent_Declare(googletest
  GIT_REPOSITORY https://github.com/google/googletest.git
  GIT_TAG v1.17.0)
FetchContent_Declare(rweather
  GIT_REPOSITORY https://github.com/rweather/arduinolibs.git
  GIT_TAG 37a76b8f7516568e1c575b6dc9268da1ccaac6b6)
FetchContent_MakeAvailable(googletest)
FetchContent_GetProperties(rweather)
if(NOT rweather_POPULATED)
  FetchContent_Populate(rweather)
endif()

set(ROOT ${CMAKE_CURRENT_SOURCE_DIR}/../..)
set(CRYPTO ${rweather_SOURCE_DIR}/libraries/Crypto)

file(GLOB ED25519_SRC ${ROOT}/lib/ed25519/*.c)
list(FILTER ED25519_SRC EXCLUDE REGEX ".*/seed\\.c$")

add_library(ham_core STATIC
  ${ED25519_SRC}
  ${CRYPTO}/Crypto.cpp ${CRYPTO}/Hash.cpp ${CRYPTO}/SHA256.cpp
  ${CRYPTO}/SHA512.cpp ${CRYPTO}/Ed25519.cpp ${CRYPTO}/Curve25519.cpp ${CRYPTO}/BigNumberUtil.cpp
  ${CMAKE_CURRENT_SOURCE_DIR}/rng_stub.cpp
  ${ROOT}/src/helpers/ham/HamCrypto.cpp
  ${ROOT}/src/helpers/ham/HamCallsign.cpp
  ${ROOT}/src/helpers/ham/HamRegion.cpp
  ${ROOT}/src/helpers/ham/HamPolicy.cpp
  ${ROOT}/src/helpers/ham/HamCompanion.cpp
  ${ROOT}/src/helpers/ham/HamAdmin.cpp
  ${ROOT}/src/Packet.cpp
  ${ROOT}/src/Dispatcher.cpp
  ${ROOT}/src/Mesh.cpp
  ${ROOT}/src/MeshHam.cpp
  ${ROOT}/src/Identity.cpp
  ${ROOT}/src/Utils.cpp
  ${ROOT}/src/helpers/StaticPoolPacketManager.cpp)
# Stream.h is the only Arduino header Packet/Dispatcher/Mesh/Utils need. It is copied to its own
# directory so the other mocks (fake SHA256.h, Identity.h, Utils.h) cannot shadow real ones.
configure_file(${ROOT}/test/mocks/Stream.h ${CMAKE_CURRENT_BINARY_DIR}/stream_mock/Stream.h COPYONLY)
target_include_directories(ham_core PUBLIC ${ROOT}/src ${ROOT}/lib/ed25519 ${CRYPTO}
  ${CMAKE_CURRENT_BINARY_DIR}/stream_mock)
target_compile_definitions(ham_core PUBLIC HAM_MODE=1)

# BaseChatMesh (companion side, M4). Needs Arduino.h: arduino_shim/ wraps the native mock
# (millis/delay) and adds stdio/ltoa. Its own directory, so the other mocks (fake SHA256.h etc.)
# cannot shadow real headers. Without MAX_GROUP_CHANNELS, so base64 is not needed.
add_library(ham_chat STATIC
  ${ROOT}/src/helpers/BaseChatMesh.cpp
  ${ROOT}/src/helpers/AdvertDataHelpers.cpp
  ${ROOT}/src/helpers/TxtDataHelpers.cpp)
target_include_directories(ham_chat PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/arduino_shim)
target_link_libraries(ham_chat PUBLIC ham_core)

enable_testing()
file(GLOB HAM_TEST_DIRS LIST_DIRECTORIES true ${ROOT}/test/test_ham_*)
foreach(dir ${HAM_TEST_DIRS})
  get_filename_component(name ${dir} NAME)
  file(GLOB src ${dir}/*.cpp)
  add_executable(${name} ${src})
  if(name STREQUAL "test_ham_chat")
    target_link_libraries(${name} ham_chat GTest::gtest_main)
  else()
    target_link_libraries(${name} ham_core GTest::gtest_main)
  endif()
  add_test(NAME ${name} COMMAND ${name})
endforeach()
