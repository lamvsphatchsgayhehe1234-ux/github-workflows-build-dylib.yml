#!/bin/bash
# Chạy trên macOS có Xcode:  ./build.sh   ->  ModsKey.dylib
set -e
cd "$(dirname "$0")"
xcrun -sdk iphoneos clang -arch arm64 -miphoneos-version-min=13.0 -fobjc-arc -dynamiclib \
  -framework UIKit -framework Foundation -framework QuartzCore -framework Network \
  -install_name @executable_path/Frameworks/ModsKey.dylib \
  -o ModsKey.dylib ModsKey.m
codesign -f -s - ModsKey.dylib 2>/dev/null || true
ls -l ModsKey.dylib
