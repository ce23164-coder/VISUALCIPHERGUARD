@echo off
REM Create Desktop Shortcut for VisualCipherGuard

echo Creating Desktop Shortcut...

REM Get the current directory
set "CURRENT_DIR=%~dp0"

REM Create VBS script to create shortcut
echo Set oWS = WScript.CreateObject("WScript.Shell") > "%TEMP%\create_shortcut_temp.vbs"
echo sLinkFile = oWS.SpecialFolders("Desktop") ^& "\VisualCipherGuard.lnk" >> "%TEMP%\create_shortcut_temp.vbs"
echo Set oLink = oWS.CreateShortcut(sLinkFile) >> "%TEMP%\create_shortcut_temp.vbs"
echo oLink.TargetPath = "%CURRENT_DIR%run_visual_cipher_guard.bat" >> "%TEMP%\create_shortcut_temp.vbs"
echo oLink.WorkingDirectory = "%CURRENT_DIR%" >> "%TEMP%\create_shortcut_temp.vbs"
echo oLink.Description = "VisualCipherGuard - Network Encryption ^& Threat Analysis" >> "%TEMP%\create_shortcut_temp.vbs"
echo oLink.IconLocation = "shell32.dll,1" >> "%TEMP%\create_shortcut_temp.vbs"
echo oLink.Save >> "%TEMP%\create_shortcut_temp.vbs"

REM Run VBS script
cscript //nologo "%TEMP%\create_shortcut_temp.vbs"

REM Clean up
del "%TEMP%\create_shortcut_temp.vbs"

echo.
echo Shortcut created successfully on Desktop!
echo You can now double-click "VisualCipherGuard" on your Desktop to run the program.
echo.
pause

