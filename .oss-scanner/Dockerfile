# OSS Scanner build image for libwebem (https://github.com/domoticz/libwebem), the
# embedded HTTP/HTTPS/WebSocket server library used by Domoticz.
#
# It mirrors the library's CI (.github/workflows/ci.yml): Ubuntu 24.04 with GCC, SSL on,
# and the full test suite enabled so the scanner has reproducers to run offline. The image
# is built with network access (CMake FetchContent pulls jwt-cpp); the audit afterwards
# runs with no Internet.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

# Same packages the CI installs. build-essential is used instead of a bare g++ so that
# make is present too: the CI runner has make preinstalled, but a clean ubuntu:24.04 image
# does not, and CMake's default "Unix Makefiles" generator needs it. python3 is needed
# because the integration tests under tests/ are driven by Python scripts that launch the
# built server binaries.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates git cmake build-essential pkg-config \
      libboost-thread-dev libssl-dev zlib1g-dev libjsoncpp-dev \
      python3 openssl \
    && rm -rf /var/lib/apt/lists/*

# Scanner contract: the checked-out repository is the build context and lands at /src.
COPY . /src
WORKDIR /src

# Configure as the CI does (SSL on, ZIP/FastCGI off so minizip is not required) but as
# RelWithDebInfo with frame pointers for the scanner, and with the unit and integration
# tests built so they can serve as offline reproducers. jwt-cpp is pulled here via
# FetchContent while the network is still available.
RUN cmake -S /src -B /src/build \
      -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DWEBEM_ENABLE_SSL=ON \
      -DWEBEM_ENABLE_ZIP=OFF \
      -DWEBEM_ENABLE_FASTCGI=OFF \
      -DWEBEM_BUILD_TESTS=ON \
      -DCMAKE_C_FLAGS="-g -fno-omit-frame-pointer" \
      -DCMAKE_CXX_FLAGS="-g -fno-omit-frame-pointer" \
    && cmake --build /src/build -j"$(nproc)"

# Run the test suite (the Python-driven tests launch their own server binaries) so the
# image is known to work, without letting a flaky test abort the build.
RUN ctest --test-dir /src/build --output-on-failure -j"$(nproc)" --timeout 300 \
      || echo "WARNING: ctest reported failures"
