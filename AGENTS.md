# AGENTS.md

Project guidance for AI coding agents working on NativeTouchID.

- Start with `COWORKER.md` for current status and Goodix MOC context, and
  `README.md` for user-facing documentation.
- Target hardware: Dell Precision 5470 and other machines using Goodix MOC USB
  `27C6:63CC`; keep `goodix533c` behavior intact.
- Build from the repository root with
  `xcodebuild -jobs 1 -scheme NativeTouchID -configuration Release build`.
- Run `Tests/goodixmoc_proto_test.cpp` after changing `goodixmoc_proto.*`.
- Keep release kext artifacts out of the source tree; place them in `Release/`.
- Do not commit `build/`, `MacKernelSDK/`, `Lilu.kext/`, or local PSK/DPAPI files.
- Installing/restarting the daemon requires interactive `sudo`.
