#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
mkdir -p build
windres resource.rc -O coff -o build/res.o
g++ -std=c++17 -O2 -DNDEBUG -s -mwindows -municode -static -static-libgcc -static-libstdc++ \
  -Wall main.cpp build/res.o -o wifi-reconnector.exe \
  -lwlanapi -liphlpapi -lwininet -lgdiplus -lcomctl32 -lole32 -luuid -lshell32 -lgdi32 -luser32 -lkernel32
echo "Built wifi-reconnector.exe"
