# Device checks

`SW device` (Windows, no admin, about 3 s) prints ok / FIX / ?? per check; `--json` for the raw values. Checked on Windows 11 Home 2026-11-21.

| Check | Source | FIX means |
|---|---|---|
| Defender realtime, signature age (<= 3 days), tamper protection | Get-MpComputerStatus | Windows Security, Virus and threat protection. "unavailable" usually means another antivirus owns it: ask which. |
| Firewall per profile | Get-NetFirewallProfile | turn the off profile on in Windows Security, Firewall |
| Last Windows update | Microsoft.Update.Session history | Settings, Windows Update; older than a month is a FIX in conversation |
| Drive encryption | Shell System.Volume.BitLockerProtection (the BitLocker cmdlets need admin) | "not available": Windows Home has Device encryption only on supported hardware; say so, no FIX. "off": Settings, Privacy and security, Device encryption |
| UAC | registry EnableLUA | must be 1 |
| SMB1 server | registry | turn off the SMB 1.0 Windows feature |
| Secure Boot, and its 2023 certificates | registry SecureBoot\State and SecureBoot\Servicing (`UEFICA2023Status`: NotStarted, InProgress, Updated) | Off: switch it on in the firmware settings. Certificate error: PC maker's firmware update, then Windows Update. NotStarted or InProgress is `??`: keep Windows Update running. Save the BitLocker or device encryption recovery key (account.microsoft.com/devices/recoverykey) before either change |
| Remote desktop | registry fDenyTSConnections | off unless the user uses it on purpose |

The 2011 Secure Boot certificates began to expire in June 2026. A PC without the 2023 set still starts and still gets ordinary updates, but no new fixes for the boot stage, BitLocker bypass fixes included (Microsoft KB5079373, KB5068202; checked 2026-12-21). Never turn Secure Boot off to work around it.

The BitLockerProtection value map (1 on, 2 off, 3 encrypting, 0 not available) comes from community sources, not Microsoft docs; the value 0 was seen on a Home box without Device encryption.

Not covered by sw.py (ask or guide): router admin password and firmware, Wi-Fi WPA2/WPA3, a backup that is offline or versioned, macOS (FileVault, Firewall, automatic updates in System Settings), phones (OS updates, screen lock, Find My, and no camera or microphone permission for social and shopping apps; Bazzell, *Extreme Privacy*, ch. 5).
