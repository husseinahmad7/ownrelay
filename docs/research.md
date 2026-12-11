# Device-recovery feature review

Review date: 2026-12-10. OwnRelay is an opt-in companion for computers you control, not a replacement for operating-system theft protection.

| Tool | Useful features | OwnRelay decision |
| --- | --- | --- |
| [Prey](https://preyproject.com/products/prey-tracking) | Cross-platform dashboard, location history and geofences. [Actions](https://support.preyproject.com/hc/en-us/articles/49235012908301-Exploring-your-Prey-panel-Security-actions) depend on platform and management setup. | Make a failed check visibly different from a fresh one. Do not copy surveillance or management functions. |
| [Apple Find My](https://support.apple.com/en-us/104978) | Locate, play sound, Lost Mode, erase. [Supported iPhones](https://support.apple.com/en-asia/guide/iphone/iph9a847efc7/ios) can be found offline and for a limited time after shutdown. | Keep native Find My and Activation Lock enabled; OwnRelay cannot reproduce that network or hardware behavior. |
| [Android Find Hub](https://support.google.com/android/answer/6160491) | Locate, ring, secure and erase; encrypted crowdsourced finding. Supported devices offer [theft-detection, offline, and remote locks](https://support.google.com/android/answer/15146908). | Use native controls and [post-reset protection](https://support.google.com/android/answer/9459346). No APK or native always-on claim. |
| [Windows Find My Device](https://support.microsoft.com/en-gb/accounts-billing/security/find-and-lock-a-lost-windows-device) | Locate and lock a Windows device through a Microsoft account when prerequisites were set before loss. | A before-loss setup and verification step matters more than a long feature list. |

## Connectivity and limits

Your second device needs a route to the first. Use a reachable private LAN or an existing [WireGuard](https://www.wireguard.com/quickstart/) mesh you operate. OwnRelay does not install a VPN, route other apps, publish peer addresses, or supply a relay. Without an existing reachable path, hard NAT and firewalls can prevent a check altogether; see [direct and relayed connections](https://tailscale.com/docs/reference/connection-types). The most recent reply is not a location and is not evidence that a theft occurred.

A powered-off, suspended, reset, disconnected, or uninstalled device cannot answer. Mobile background execution has OS restrictions ([Android](https://developer.android.com/develop/sensors-and-location/location/background), [Apple](https://developer.apple.com/documentation/corelocation/handling-location-updates-in-the-background)). A future Tauri UI would not change those limits. A native VPN provider would be separate work with OS and distribution requirements ([Android VPN](https://developer.android.com/develop/connectivity/vpn), [Apple App Review](https://developer.apple.com/app-store/review/guidelines/#vpn)). Use a strong screen lock and full-disk encryption alongside the OS recovery service. Share recovery details only with a trusted person; never publish keys or real device identifiers.
