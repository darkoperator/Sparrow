; Hooks into Tauri's NSIS installer, added by scripts/release.sh through its release-only config (never by
; tauri.conf.json, so development builds are unaffected). The installer ships sparrow.exe and sparrow-path.ps1 beside
; the app; these hooks put the CLI on the user PATH and install the agent skills. Nothing here can fail the install:
; every result is logged to the details view and the installer goes on.

!macro NSIS_HOOK_POSTINSTALL
  DetailPrint "Adding $INSTDIR to your PATH"
  nsExec::ExecToLog 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\sparrow-path.ps1" -Action Add -Dir "$INSTDIR"'
  Pop $0
  nsExec::ExecToLog 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\sparrow-path.ps1" -Action Others -Dir "$INSTDIR"'
  Pop $0
  DetailPrint "Installing the agent skills"
  ; Never --force: skills the user edited or wrote are kept.
  nsExec::ExecToLog '"$INSTDIR\sparrow.exe" skills install'
  Pop $0
  ${If} $0 != 0
    DetailPrint "The agent skills were not installed (exit $0). Run: sparrow skills install"
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; An upgrade runs the old uninstaller with /UPDATE and installs again right after; keep the PATH entry then.
  ${If} $UpdateMode <> 1
    nsExec::ExecToLog 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\sparrow-path.ps1" -Action Remove -Dir "$INSTDIR"'
    Pop $0
    DetailPrint "The agent skills were left in place; remove them from your agents' skills folders if you want."
  ${EndIf}
!macroend
