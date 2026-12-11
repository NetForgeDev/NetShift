!include "MUI2.nsh"

!ifndef VERSION
  !define VERSION "1.1.0"
!endif

Name "NetShift ${VERSION}"
OutFile "..\NetShift-Setup.exe"
InstallDir "$PROGRAMFILES64\NetShift"
InstallDirRegKey HKLM "Software\NetForgeDev\NetShift" "InstallDir"
RequestExecutionLevel admin

!define MUI_ICON "..\assets\netshift.ico"
!define MUI_UNICON "..\assets\netshift.ico"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\NetShift.exe"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "..\LICENSE"
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Section "NetShift (Required)" SecCore
  SectionIn RO
  nsExec::ExecToStack 'sc query NetShiftDns'
  Pop $0
  nsExec::Exec 'sc stop NetShiftDns'
  IfSilent 0 +2
    Sleep 1000
  SetOutPath "$INSTDIR"
  File "..\target\release\NetShift.exe"
  File "..\LICENSE"
  StrCmp $0 "0" 0 +2
    nsExec::Exec 'sc start NetShiftDns'
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  WriteRegStr HKLM "Software\NetForgeDev\NetShift" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetShift" "DisplayName" "NetShift"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetShift" "Publisher" "NetForgeDev"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetShift" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetShift" "DisplayIcon" "$INSTDIR\NetShift.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetShift" "UninstallString" '"$INSTDIR\Uninstall.exe"'

  CreateDirectory "$SMPROGRAMS\NetShift"
  CreateShortcut "$SMPROGRAMS\NetShift\NetShift.lnk" "$INSTDIR\NetShift.exe"
  CreateShortcut "$SMPROGRAMS\NetShift\Uninstall.lnk" "$INSTDIR\Uninstall.exe"
SectionEnd

Section "Desktop Shortcut" SecDesktop
  CreateShortcut "$DESKTOP\NetShift.lnk" "$INSTDIR\NetShift.exe"
SectionEnd

Section /o "Install & Start Local DNS Service" SecService
  nsExec::Exec 'sc create NetShiftDns binPath= "\"$INSTDIR\NetShift.exe\" --service" start= auto DisplayName= "NetShift DNS Engine"'
  nsExec::Exec 'sc start NetShiftDns'
SectionEnd

Section "Uninstall"
  nsExec::Exec 'sc stop NetShiftDns'
  Sleep 500
  nsExec::Exec 'sc delete NetShiftDns'
  nsExec::Exec 'schtasks /Delete /TN NetShift /F'
  Delete "$DESKTOP\NetShift.lnk"
  Delete "$SMPROGRAMS\NetShift\NetShift.lnk"
  Delete "$SMPROGRAMS\NetShift\Uninstall.lnk"
  RMDir "$SMPROGRAMS\NetShift"
  Delete "$INSTDIR\NetShift.exe"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKLM "Software\NetForgeDev\NetShift"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetShift"
SectionEnd

Function .onInstSuccess
  IfSilent 0 +2
    Exec '"$INSTDIR\NetShift.exe"'
FunctionEnd