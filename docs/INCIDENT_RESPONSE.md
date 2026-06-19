# Incident Response Playbook

Use this playbook when SentinelGuard or another security tool finds suspicious activity.

## 1. Preserve

- Do not delete files immediately.
- Disconnect from the network if active compromise is suspected.
- Save SentinelGuard reports and screenshots of suspicious alerts.
- Note the date, time, user account, and device name.

## 2. Contain

- Change passwords from a different trusted device.
- Revoke unknown sessions in email, cloud storage, banking, and social accounts.
- Disable suspicious startup entries only after saving evidence.
- Remove remote access tools that you did not install or approve.

## 3. Investigate

- Review new local users and administrator group changes.
- Check recent installed software and browser extensions.
- Inspect startup entries, scheduled tasks, services, and active network connections.
- Compare against a known-good SentinelGuard baseline if available.

## 4. Recover

- Update the operating system and security software.
- Run a reputable antivirus or EDR full scan.
- Restore from a known-good backup if system trust is low.
- Re-enable network access only after suspicious persistence is removed.

## 5. Harden

- Enable MFA for important accounts.
- Use a password manager with unique passwords.
- Remove unused remote desktop and screen-sharing tools.
- Keep automatic updates enabled.
- Create a new SentinelGuard baseline after cleanup.
