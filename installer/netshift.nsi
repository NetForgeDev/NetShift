!include "MUI2.nsh"
!include "x64.nsh"

!ifndef VERSION
  !define VERSION "2.0.0"
!endif

Name "NetShift ${VERSION}"
OutFile "..\NetShift-Windows-Setup.exe"
InstallDir "$PROGRAMFILES64\NetShift"
InstallDirRegKey HKLM "Software\NetShift" "InstallDir"
RequestExecutionLevel admin
Unicode true
SetCompressor /SOLID lzma

!define MUI_ICON "..\assets\netshift.ico"
!define MUI_UNICON "..\assets\netshift.ico"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\NetShift.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Launch NetShift"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "..\LICENSE"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH

!insertmacro MUI_LANGUAGE "English"

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "NetShift"
VIAddVersionKey "CompanyName" "NetForgeDev"
VIAddVersionKey "FileDescription" "NetShift Installer"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Copyright (c) 2026 NetForgeDev (GPL-3.0)"

Var ServiceWasRunning

Section "Install"
  SetOutPath "$INSTDIR"

  ; Stop existing Windows Service & any running NetShift GUI/Tray instances so upgrade never fails with file-lock error
  StrCpy $ServiceWasRunning "0"
  nsExec::ExecToStack 'sc.exe query NetShiftDns'
  Pop $0
  Pop $1
  ${If} $0 == 0
    nsExec::ExecToLog 'sc.exe stop NetShiftDns'
    StrCpy $ServiceWasRunning "1"
    Sleep 1200
  ${EndIf}

  nsExec::ExecToLog 'taskkill.exe /F /IM NetShift.exe'
  Sleep 600

  File "..\target\release\NetShift.exe"
  File "..\LICENSE"
  File "..\README.md"

  WriteUninstaller "$INSTDIR\Uninstall.exe"

  CreateDirectory "$SMPROGRAMS\NetShift"
  CreateShortcut "$SMPROGRAMS\NetShift\NetShift.lnk" "$INSTDIR\NetShift.exe"
  CreateShortcut "$SMPROGRAMS\NetShift\Uninstall NetShift.lnk" "$INSTDIR\Uninstall.exe"
  CreateShortcut "$DESKTOP\NetShift.lnk" "$INSTDIR\NetShift.exe"

  WriteRegStr HKLM "Software\NetShift" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetShift" "DisplayName" "NetShift"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetShift" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetShift" "Publisher" "NetForgeDev"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetShift" "DisplayIcon" "$INSTDIR\NetShift.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetShift" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetShift" "NoModify" 1
  WriteRegDWORD HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetShift" "NoRepair" 1

  ; If the service existed prior to upgrade, restart it with the new binary
  ${If} $ServiceWasRunning == "1"
    nsExec::ExecToLog 'sc.exe start NetShiftDns'
  ${EndIf}

  ; In silent self-update mode (/S), relaunch NetShift automatically after install completes
  ${If} ${Silent}
    Exec '"$INSTDIR\NetShift.exe"'
  ${EndIf}
SectionEnd

Section "Uninstall"
  ; Cleanly stop & remove Windows Service (restores adapter DNS cleanly on ServiceControl::Stop)
  nsExec::ExecToLog 'sc.exe stop NetShiftDns'
  Sleep 1200
  nsExec::ExecToLog 'sc.exe delete NetShiftDns'

  ; Remove logon autostart scheduled task & stop any running GUI/Tray worker
  nsExec::ExecToLog 'schtasks.exe /Delete /TN NetShift /F'
  nsExec::ExecToLog 'taskkill.exe /F /IM NetShift.exe'
  Sleep 600

  Delete "$INSTDIR\NetShift.exe"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  Delete "$DESKTOP\NetShift.lnk"
  Delete "$SMPROGRAMS\NetShift\NetShift.lnk"
  Delete "$SMPROGRAMS\NetShift\Uninstall NetShift.lnk"
  RMDir "$SMPROGRAMS\NetShift"

  DeleteRegKey HKLM "Software\NetShift"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetShift"
SectionEnd