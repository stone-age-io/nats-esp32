# NATS firmware update example
cmake_minimum_required(VERSION 3.16)

# The version this build reports. Bump it for each release you upload.
set(PROJECT_VER "1.0.0")

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(nats-ota-example)
