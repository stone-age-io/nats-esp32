# Spike: does the client reach a nats-server from QEMU over the emulated
# OpenCores Ethernet MAC? See tests/qemu/README.md.
cmake_minimum_required(VERSION 3.16)
set(EXTRA_COMPONENT_DIRS $ENV{IDF_PATH}/examples/common_components/protocol_examples_common)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(nats-qemu-spike)
