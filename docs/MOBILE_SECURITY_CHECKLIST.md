# Mobile Security Checklist

SentinelGuard does not deeply scan phones directly. Android and iOS restrict access to many system areas, so mobile investigation usually needs built-in security screens, vendor tools, MDM, or forensic products.

## Android

- Update Android and Google Play system updates.
- Review installed apps and remove unknown APKs.
- Check Settings > Security for unknown device admin apps.
- Disable "Install unknown apps" for browsers and messaging apps.
- Review accessibility permissions for apps you do not fully trust.
- Check VPN, private DNS, and certificate authority settings.
- Review battery usage and data usage for unexpected background activity.
- Run Google Play Protect and a reputable mobile security app.

## iPhone and iPad

- Update iOS or iPadOS.
- Review Settings > General > VPN & Device Management.
- Remove unknown configuration profiles or MDM enrollment.
- Check Apple ID devices and remove unknown devices.
- Review app privacy permissions for location, microphone, camera, and photos.
- Check for unexpected calendars, mail accounts, or VPN settings.
- Enable Lockdown Mode if you are a high-risk target.

## Account Safety

- Change passwords from a trusted device.
- Enable MFA, preferably with authenticator apps or security keys.
- Review active sessions in email, cloud, messaging, and social accounts.
- Revoke suspicious OAuth app access.
