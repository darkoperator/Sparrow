; Hooks into Tauri's NSIS installer, added by scripts/release.sh through its release-only config (never by
; tauri.conf.json, so development builds are unaffected). The installer ships sparrow.exe and sparrow-path.ps1 beside
; the app; these hooks put the CLI on the user PATH and install the agent skills. Nothing here can fail the install:
; every result is logged to the details view and the installer goes on.

; A running sparrow.exe (an agent's command, a long ingest) locks the file: the install would leave the old CLI in place
; and still report success. Tauri's own check for the app handles it the same way: the window asks to close it, a
; silent or passive install closes it.
!macro NSIS_HOOK_PREINSTALL
  !insertmacro CheckIfAppIsRunning "$INSTDIR\sparrow.exe" "The sparrow command"
!macroend

!macro NSIS_HOOK_POSTINSTALL
  DetailPrint "Adding $INSTDIR to your PATH"
  nsExec::ExecToLog 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\sparrow-path.ps1" -Action Add -Dir "$INSTDIR"'
  Pop $0
  nsExec::ExecToLog 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\sparrow-path.ps1" -Action Others -Dir "$INSTDIR"'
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
  !insertmacro CheckIfAppIsRunning "$INSTDIR\sparrow.exe" "The sparrow command"
  ; The PATH entry comes off only once the uninstall has really happened (POSTUNINSTALL): before that, a cancel at
  ; "Sparrow is running" would leave the CLI installed but off PATH. The helper is copied out first, because the
  ; uninstall deletes it. $UpdateMode is 1 only when the updater runs the old uninstaller with /UPDATE; the install
  ; that follows puts the entry back, so leave it.
  ${If} $UpdateMode <> 1
    InitPluginsDir
    CopyFiles /SILENT "$INSTDIR\sparrow-path.ps1" "$PLUGINSDIR\sparrow-path.ps1"
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ${If} $UpdateMode <> 1
  ${AndIf} ${FileExists} "$PLUGINSDIR\sparrow-path.ps1"
    nsExec::ExecToLog 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\sparrow-path.ps1" -Action Remove -Dir "$INSTDIR"'
    Pop $0
    DetailPrint "The agent skills were left in place; remove them from your agents' skills folders if you want."
  ${EndIf}
!macroend
