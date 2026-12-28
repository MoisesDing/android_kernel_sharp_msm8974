# Sharp AQUOS PHONE Xx mini 303SH (`PA23`) — Linux 3.4.113 Kernel for LineageOS 18.1 (Android 11)

> **Release Patches, SELinux Enforcing Policy, Flashing Guide & Prebuilt Downloads**:
> - Android 11 (LineageOS 18.1 `v5`): [`MoisesDing/sharp_303sh_lineageos18`](https://github.com/MoisesDing/sharp_303sh_lineageos18)
> - OrangeFox Recovery R11.1 `v2` Device Tree: [`MoisesDing/orangefox_device_sharp_pa23`](https://github.com/MoisesDing/orangefox_device_sharp_pa23)

This repository (`pa23-los18` branch) contains the **Linux 3.4.113** kernel source, Android 11 kernel backport patcher, custom native C Sensors HAL, and OrangeFox Recovery R11.1 device tree for the **Sharp AQUOS PHONE Xx mini 303SH (`PA23` / `SBM303SH`, MSM8974 ARMv7)**.

---

## Key Features (`pa23-los18` @ `626779d`)

- **Android 11 (LineageOS 18.1) Kernel Backports** (`.github/patches/apply_los18_patches.py`):
  - **LZMA Kernel Compression (`CONFIG_KERNEL_LZMA=y`)**: Shrinks `zImage` to `~5.91 MiB`, staying safely under 303SH `aboot`'s strict **8.000 MiB** ceiling.
  - **System-as-Root Early Mount**: `/firmware/android/fstab/system` DT node + `vfs_fstat()` `fget_raw_light()` fix (`O_PATH` `realpath()` for Android 11 Bionic).
  - **64-bit Binder & Syscalls**: Multi-node binder (`binder,hwbinder,vndbinder`), `sys_seccomp`, `sys_getrandom`, `sys_memfd_create`, `PR_SET_NO_NEW_PRIVS`, `PR_CAP_AMBIENT`, `HAVE_ARCH_SECCOMP_FILTER`, `alarmtimer` (`CLOCK_*_ALARM` `timerfd`), `CONFIG_FUSE_FS=y`, updated SELinux (`v30`), and `perf_remove_from_context()` NULL-dereference fix.
  - **USB, Networking & Wi-Fi**: `virgo` FunctionFS (`f_fs.c` SuperSpeed/dwc3 alignment for Android 11 `adbd`), `f_mtp.c` NULL guard, `NL80211_ATTR_MAC` (`wificond`), `FRA_UID_RANGE` (`netd`), Sony `cm-11.0` Prima `3.2.3.172` WLAN driver.
- **Sharp 303SH Hardware Drivers**:
  - **BDIC RGB Notification / Charging LED Bridge** (`drivers/sharp/shdisp/shdisp_kerl.c`): Standard `/sys/class/leds/{red,green,blue,rgb}` sysfs interface with Sharp `firefly` breathing effect.
  - **Sweep ON / Double-Tap Screen-Off Wake & Zero-Lag Touch** (`drivers/sharp/shtps/sy3000/tm2923-002/shtps_rmi_spi.c`): `LPWG` enabled by default (`lpwg_enable` live param), drag smoothing disabled, 232 runtime sysfs parameters exposed.
  - **Front Camera Samsung S5K8AAYX** (`drivers/media/platform/msm/camera_v2/sensor/s5k8aayx.c` + `17 MHz` GP1 clock + DTS) & **Rear Camera Sony IMX135 + Flash**.
  - **QPNP Vibrator** (`CONFIG_QPNP_VIBRATOR=y`), **IRIS FM Radio** (`CONFIG_RADIO_IRIS=y`), **WCD9320 Audio**, **MPU9150 9-axis IMU**, and **IGZO `shdisp`**.
- **Native C Sensors HAL** (`.github/hal/sensors_pa23.c`): `SENSORS_DEVICE_API_VERSION_1_3` HAL for MPU9150 + BDIC ALS + proximity.
- **OrangeFox Recovery R11.1 Device Tree** (`.github/orangefox/device_sharp_pa23/` + `repack_qcdt_recovery.py`).

---

## Reproducible Cloud Builds (GitHub Actions)

All build pipelines are automated under `.github/workflows/`:
- **Kernel (`zImage` + `sharp-pa23-msm8974-v2.{0-1,2}.dtb`)**: `.github/workflows/build-kernel.yml`
- **Native Sensors HAL (`sensors.msm8974.so`)**: `.github/workflows/build-hal.yml`
- **OrangeFox Recovery R11.1 (`pa23`)**: `.github/workflows/build-orangefox.yml`

To pack the resulting kernel artifacts into a 303SH **QCDT v1** `boot.img`, apply the `v5` userspace/SELinux patches, or follow the step-by-step flashing guide, see [`MoisesDing/sharp_303sh_lineageos18`](https://github.com/MoisesDing/sharp_303sh_lineageos18).

---

## Branches

- `pa23-los18`: **LineageOS 18.1 (Android 11)** — primary active branch (`v5` SELinux Enforcing)
- `pa23-los14`: Legacy LineageOS 14.1 (Android 7.1.2) bring-up branch
- `caf`: Upstream base branch (`vufa/android_kernel_sharp_msm8974`)

## License & Credits

- Linux kernel source is licensed under **GNU GPLv2** (see [`COPYING`](COPYING)).
- Forked from [`vufa/android_kernel_sharp_msm8974`](https://github.com/vufa/android_kernel_sharp_msm8974); Android 11 kernel backports referenced from `Mi3-4-Dev/android_kernel_xiaomi_virgo` (`lineage-18.1`) and `LineageOS/android_kernel_samsung_msm8974`.
