#!/bin/sh -e

# Builds static OpenSSL for iOS (arm64) into scripts/deps, next to libuv.
# Run it from the scripts directory: cd scripts && ./build.openssl3.ios.sh

OPENSSL_VERSION="3.5.10"
OPENSSL_SHA256="809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"
MIN_IOS_VERSION="13.0"

mkdir -p deps
mkdir -p deps/include
mkdir -p deps/lib

mkdir -p build && cd build

curl -fL https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz -o openssl-${OPENSSL_VERSION}.tar.gz
echo "${OPENSSL_SHA256}  openssl-${OPENSSL_VERSION}.tar.gz" | shasum -a 256 -c -
tar -xzf openssl-${OPENSSL_VERSION}.tar.gz

cd openssl-${OPENSSL_VERSION}
./Configure ios64-xcrun -no-shared -no-asm -no-zlib -no-comp -no-dgram -no-filenames -no-cms -no-tests -no-apps -no-module -no-autoload-config -miphoneos-version-min=${MIN_IOS_VERSION}
make -j$(sysctl -n hw.ncpu) build_libs
cp -fr include ../../deps
cp libcrypto.a ../../deps/lib
cp libssl.a ../../deps/lib
cd ..
