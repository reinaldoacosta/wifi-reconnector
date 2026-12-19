# Wi-Fi Reconnector

A lightweight Windows system tray utility written in C++ (Win32 API) that keeps a Windows Wi-Fi adapter connected to your saved networks in a user-defined priority order.

## Features

- **System Tray Integration**: Runs quietly in the background with status icons for connected, available, and disconnected states.
- **Priority-Based Auto-Reconnect**: Automatically connects and stays connected to your saved Wi-Fi networks according to your configured priority order.
- **Available Networks & Status**: View nearby networks, signal strength, security status, and bandwidth/connection status.
- **Hidden Network Support**: Connect to hidden SSIDs with configurable security settings.
- **Native & Lightweight**: Built directly against the Windows WLAN API (`wlanapi`), IP Helper API (`iphlpapi`), and Win32/GDI+ with no external runtime dependencies (statically linked).

## Download

Grab the latest pre-built `wifi-reconnector.exe` from the [Releases](https://github.com/reinaldoacosta/wifi-reconnector/releases) page.

## Building from Source

### Prerequisites

- **MinGW-w64** (`g++` with C++17 support and `windres`)

### Windows

Run the included batch script:

```bat
build.bat
```

### Linux / MSYS2 / Cross-compile

Run the included shell script:

```sh
./build.sh
```

Both scripts compile `resource.rc` into `build/res.o` and output a statically linked `wifi-reconnector.exe`.
