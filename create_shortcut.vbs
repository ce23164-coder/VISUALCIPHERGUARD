Set oWS = WScript.CreateObject("WScript.Shell")
sLinkFile = oWS.SpecialFolders("Desktop") & "\VisualCipherGuard.lnk"
Set oLink = oWS.CreateShortcut(sLinkFile)
oLink.TargetPath = WScript.Arguments(0) & "\run_visual_cipher_guard.bat"
oLink.WorkingDirectory = WScript.Arguments(0)
oLink.Description = "VisualCipherGuard - Network Encryption & Threat Analysis"
oLink.IconLocation = "shell32.dll,1"
oLink.Save
WScript.Echo "Shortcut created on Desktop: VisualCipherGuard.lnk"

