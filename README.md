# NativeTouchID

Current version: **2.0.0**

A [Lilu](https://github.com/acidanthera/Lilu) plugin providing native macOS Touch ID support for third-party fingerprint sensors on macOS.

> [!WARNING]
> Unlike Apple's Touch ID, NativeTouchID has no hardware Secure Enclave. Host-match sensors store templates and any sensor PSK on the host under `root` (`0700`/`0600`); match-on-chip sensors retain fingerprint templates on the sensor, whose firmware controls their protection. Neither mode protects against a compromised `root` account or unencrypted offline disk access to host-side state. Enabling **FileVault** is strongly recommended, and any leftover `.dpapi` or `.psk` files on Windows or external media should be deleted after setup.
>
> This project is provided as-is for convenience and interoperability. Use it at your own risk, and do not rely on it for high-security environments.

#### Screenshots

![Touch ID Settings, sudo Prompt, and Sensor Status](Assets/overview.jpg)

| Add Fingerprint | Passwords | Passkey |
| :---: | :---: | :---: |
| ![Add Fingerprint](Assets/add-fingerprint.png) | ![Unlock Passwords with Touch ID](Assets/passwords.png) | ![Microsoft Edge Passkey](Assets/passkey.png) |

#### Compatibility

NativeTouchID is compatible with macOS Ventura 13 up to macOS Tahoe 26.

Supported fingerprint sensors:

| Driver | USB ID | Sensor | Notes |
|---|---|---|---|
| `goodix533c` | `27C6:533C` | Goodix `GF5288` / `GM168SEC` | Match-on-Host (Milan), TLS 1.2-PSK (Windows Hello dual-boot) |
| `goodixmoc` | `27C6:63CC` | Goodix MOC (Dell Precision 5470 and other models with the same sensor) | Match-on-Chip; daemon initialization validated on Dell Precision 5470; only NativeTouchID templates are removed |

The `goodixmoc` driver matches the USB ID `27C6:63CC`, so it applies to the Dell Precision 5470 and any other machine using the same Goodix MOC USB sensor. If your model reports a different USB ID, run `sudo ntidctl sensors` to check whether it is detected.

#### Boot Arguments
- `-ntidoff` to disable NativeTouchID
- `-ntiddbg` to enable debug logging (Debug builds)
- `-ntidbeta` to enable loading on unsupported macOS versions

#### Installation

The prebuilt release artifacts are kept in the `Release/` folder (the kernel extension is not part of the source tree):

- `Release/NativeTouchID.kext` — the release kernel extension
- `Release/NativeTouchID-2.0.0-RELEASE.zip` — complete package containing `NativeTouchID.kext`, `ntidd`, `ntidctl`, the launchd plist, and installer scripts

1. Add `NativeTouchID.kext` to OpenCore `Kernel -> Add` **after** `Lilu.kext`, then reboot.
2. Extract `Release/NativeTouchID-2.0.0-RELEASE.zip` (or use an existing extracted release folder) and install the daemon:
   ```sh
   ./install_daemon.sh
   ```
   Pass `--debug` to log daemon output to `/var/log/ntidd.log`.
3. Add your fingerprints in **System Settings -> Touch ID & Password**.
4. Optionally enable Touch ID for `sudo`:
   ```sh
   sed "s/^#auth/auth/" /etc/pam.d/sudo_local.template | sudo tee /etc/pam.d/sudo_local
   ```
5. Check daemon and sensor status:
   ```sh
   sudo ntidctl status
   sudo ntidctl sensors
   sudo ntidctl list
   ```

To uninstall, run `./install_daemon.sh uninstall` (add `--purge` to also delete saved fingerprints and PSK).

#### Building from Source

1. Initialize the sensor library submodule:
   ```sh
   git submodule update --init --recursive
   ```
2. Install the build prerequisites in the repository root (both are gitignored):
   - `MacKernelSDK` (Apple's kernel SDK headers)
   - `Lilu.kext` (Lilu 1.7.2 prebuilt SDK; its headers are required by the kernel extension)
3. Build the Release configuration from the repository root:
   ```sh
   xcodebuild -jobs 1 -scheme NativeTouchID -configuration Release build
   ```
4. Run the standalone Goodix MOC protocol test:
   ```sh
   clang++ -std=c++17 -Wall -Wextra -ITests Tests/goodixmoc_proto_test.cpp \
     NativeTouchID/daemon/sensors/goodixmoc/goodixmoc_proto.cpp -o /tmp/goodixmoc_proto_test
   /tmp/goodixmoc_proto_test
   ```

Build products are written to `build/Release/`. Copy `build/Release/NativeTouchID/NativeTouchID.kext` into `Release/` when preparing a release; do not place the kext in the source tree.

#### Goodix MOC Notes (Dell Precision 5470)

- The sensor enumerates as USB `27C6:63CC` with vendor-specific interface 0 and bulk endpoints `0x01` (OUT) and `0x83` (IN). macOS does not create an `IOUSBHostInterface` node until configuration 1 is selected, so the daemon resets and reconfigures the device on open.
- Bulk IN transfers are padded to 64-byte multiples and may include zero-length packets before the real response. The daemon skips empty reads and accepts padded transfers.
- `UPDATE_CONFIG` must be sent with subcommand `1` (`WriteConfigToFlash`); subcommand `0` is acknowledged but produces no response.
- Use `--debug` and `sudo tail -f /var/log/ntidd.log` when diagnosing initialization or enrollment issues. A healthy startup ends with:
  ```
  [ntid] ready (sensor=goodixmoc:ready fw=01010280 templates=match-on-chip control=/var/run/ntid.sock)
  ```

#### Windows Hello Dual-Boot

For `goodix533c` sensors already configured with Windows Hello, NativeTouchID reuses the existing TLS 1.2 PSK read-only without breaking Windows Hello:

1. Run `./install_daemon.sh` on macOS. When a Windows-provisioned PSK is detected, it exports `<sensor>.dpapi` into the same folder.
2. Copy `<sensor>.dpapi` and `decrypt_psk.bat` to the Windows installation and run `decrypt_psk.bat` as Administrator to generate `<sensor>.psk`.
3. Copy `<sensor>.psk` back into the folder on macOS and re-run `./install_daemon.sh`.

Repeat these steps if Windows writes a new PSK to the sensor:
- Reinstalling or resetting Windows
- Clearing or resetting the TPM
- Resetting Windows Hello or reinstalling the Windows fingerprint driver

#### Credits
- [Apple](https://www.apple.com) for macOS
- [vit9696](https://github.com/vit9696) for [Lilu](https://github.com/acidanthera/Lilu)
- [seaweeduk](https://github.com/seaweeduk) for [goodix53x5-libfprint](https://github.com/seaweeduk/goodix53x5-libfprint)
