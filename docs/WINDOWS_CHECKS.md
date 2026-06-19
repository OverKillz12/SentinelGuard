# Windows Checks

For best visibility, run PowerShell as Administrator before starting SentinelGuard.

SentinelGuard collects:

- Running processes from `tasklist`
- TCP connections from `Get-NetTCPConnection`
- Startup registry entries
- Windows services and executable paths
- Scheduled tasks
- Local users
- Recent Security events for failed logons and account changes

High-value manual checks:

- Windows Security > Virus & threat protection > Protection history
- Event Viewer > Windows Logs > Security
- Task Scheduler Library for unknown tasks
- Services app for unknown auto-start services
- Browser extensions and recently installed software
- Remote Desktop settings and remote access applications
