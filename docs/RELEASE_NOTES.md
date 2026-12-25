**LocalGuard keeps your Windows PC updated, safe and clean, and says in plain words what it does.** No account, no ads, no tracking.

## Download

**[LocalGuard-Setup-{version}-win-x64.exe](https://github.com/ShehmirRehman1/LocalGuard/releases/download/v{version}/LocalGuard-Setup-{version}-win-x64.exe)** for Windows 10 and 11.

1. Open the file you downloaded.
2. Windows may say *Windows protected your PC*. Click **More info**, then **Run anyway**. It says this because LocalGuard is not signed with a paid certificate yet.
3. Click **Yes** when Windows asks for permission. The window names an unknown publisher, for the same reason.

You already have LocalGuard? Open *Settings*, then the page about LocalGuard, and click *Check for Updates*.

## What is new

Almost everything. This is the first big version since 0.7.0.

- **A new look.** One calm window that shows what to fix now and what can wait. *Fix All* does what is safe, after one question.
- **Known vulnerabilities.** 854 apps, Windows itself and driver files are compared with public lists of vulnerabilities, on your PC.
- **Network.** Block known attackers, lock the PC in public Wi-Fi, see which program talks to where, and remove old firewall permissions.
- **Safer updates.** LocalGuard checks after an update whether the app still works, and puts the old version back if not.
- **Uninstall and clean.** Remove several apps in one go, move leftovers aside, clean browser and app caches, and find big files.
- **33 protection checks** and 18 extra protections, each with what it changes and how to go back.
- **Reports that help.** A web page with only what needs you, and a file that an AI can use to guide you.

## Good to know

- The protections on the *Network* page are new and have only been tested automatically so far. Each one asks first and can be undone.
- Coming from 0.7.0, your scan history starts again. Your apps and files are not touched.
- [Every feature and how well it is tested](https://github.com/ShehmirRehman1/LocalGuard/blob/v{version}/docs/FEATURES.md) and [every change](https://github.com/ShehmirRehman1/LocalGuard/blob/v{version}/CHANGELOG.md)

<details>
<summary>Other files, and how to check the download</summary>

- `LocalGuard-{version}-win-x64-portable.zip` runs without installing. Unzip it and open `LocalGuard.App.exe`.
- `checksums.txt` holds the fingerprint of each file, and `bom.json` lists every part LocalGuard is made of.

```powershell
Get-FileHash .\LocalGuard-Setup-{version}-win-x64.exe -Algorithm SHA256
gh attestation verify .\LocalGuard-Setup-{version}-win-x64.exe --repo ShehmirRehman1/LocalGuard
```

</details>
