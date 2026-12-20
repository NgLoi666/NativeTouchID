# Co-worker handoff

This folder is a source snapshot of **NativeTouchID 2.0.0** for continuing work on the
Dell Precision 5470 (and other laptops using the same Goodix MOC sensor).

## Current status

- Sensor: Goodix MOC USB `27C6:63CC` on Dell Precision 5470.
- Daemon initializes the sensor successfully:
  - `GetVersion` → firmware `01010280`
  - `UpdateConfig` (subcommand `1`, write to flash)
  - `GetFingerList`
  - `[ntid] ready (sensor=goodixmoc:ready fw=01010280 templates=match-on-chip control=/var/run/ntid.sock)`
- Next validation step: enroll a fingerprint in System Settings → Touch ID &
  Password, check `sudo ntidctl list`, then test matching.

## Layout

- `NativeTouchID/kext/` — Lilu plugin kernel extension.
- `NativeTouchID/daemon/` — userspace daemon:
  - `transport/ntid_usb_iokit.cpp` — IOKit USB open/reset/configuration, bulk I/O.
  - `sensors/goodixmoc/` — Goodix MOC protocol and sensor driver.
  - `sensors/goodix533c/` — Goodix Milan driver.
  - `core/`, `cli/`, `matcher/` — daemon core, `ntidctl`, matching.
- `Tests/goodixmoc_proto_test.cpp` — standalone protocol test.
- `Tools/install_daemon.sh` — installs/restarts the launchd daemon.
- `Release/` — prebuilt release artifacts (`NativeTouchID.kext` and the full zip).
- `SESSION_HANDOFF.md` — detailed session notes and root-cause history.

## Key Goodix MOC fixes already applied

1. `readPacket()` skips zero-length bulk IN transfers before the real response.
2. `decodePacket()` accepts USB transfers padded to 64-byte multiples (the header
   length field describes the unpadded packet).
3. `NTIDUSBDevice::open()` resets and reopens the device before claiming the
   interface, clearing stale unread IN packets that caused `WritePipeTO` to time
   out with `0xe0004051`.
4. `UPDATE_CONFIG` uses subcommand `1` (`kCmdWriteConfigToFlash`); subcommand `0`
   is ACKed but never returns a data response.
5. `install_daemon.sh` waits for `launchctl bootout` to finish and retries
   `launchctl bootstrap` to avoid `Bootstrap failed: 5`.

## Build and test

The release package is already in `Release/`. To rebuild from source you need
the gitignored prerequisites (`MacKernelSDK` and `Lilu.kext` SDK) in the repo
root; see `README.md` → "Building from Source".

```sh
clang++ -std=c++17 -Wall -Wextra -ITests Tests/goodixmoc_proto_test.cpp \
  NativeTouchID/daemon/sensors/goodixmoc/goodixmoc_proto.cpp -o /tmp/goodixmoc_proto_test
/tmp/goodixmoc_proto_test
```

## Install / debug

```sh
sudo truncate -s 0 /var/log/ntidd.log
cd /path/to/extracted/release
sudo ./install_daemon.sh --debug
sudo tail -f /var/log/ntidd.log
sudo ntidctl status
sudo ntidctl sensors
sudo ntidctl list
```

`WritePipeTO failed (0xe0004051)` lines in an old log are stale if the tail ends
with `[ntid] ready ...`; use `sudo truncate -s 0 /var/log/ntidd.log` rather than
`sudo : > ...` (the shell redirection would run as your user).
