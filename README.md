# NativeTouchID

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
| `goodixmoc` | `27C6:63CC` | Goodix MOC (Dell Precision 5470) | Match-on-Chip; only NativeTouchID templates are removed; hardware validation pending |

#### Boot Arguments
- `-ntidoff` to disable NativeTouchID
- `-ntiddbg` to enable debug logging (Debug builds)
- `-ntidbeta` to enable loading on unsupported macOS versions

#### Installation

1. Add `NativeTouchID.kext` to OpenCore `Kernel -> Add` **after** `Lilu.kext`, then reboot.
2. From the extracted release folder, install the daemon:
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
