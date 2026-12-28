; Stop a running sbypass and its engine so files can be replaced. The app goes first, or it would restart the engine.
; Never add /T: an update starts this installer as a child of sbypass.exe, so killing the tree of an app
; that is still exiting would kill the installer too.
; System tools are always called by full path: Windows searches the installer's own folder first, which is
; often the user's download folder.
!macro SBYPASS_STOP
  nsExec::Exec '"$SYSDIR\taskkill.exe" /F /IM sbypass.exe'
  Pop $0
  nsExec::Exec '"$SYSDIR\taskkill.exe" /F /IM sbypass-engine.exe'
  Pop $0
!macroend

!macro NSIS_HOOK_PREINSTALL
  !insertmacro SBYPASS_STOP
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro SBYPASS_STOP
  ; Real uninstall only (not when an update runs the old uninstaller):
  ; remove the autostart task. Settings in ProgramData are kept.
  ${If} $UpdateMode <> 1
    nsExec::Exec '"$SYSDIR\schtasks.exe" /Delete /TN sbypass_AutoStart /F'
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ; "Uygulama verilerini sil" checked on a real uninstall: also remove
  ; settings and logs in %ProgramData%\sbypass (admin-only ACL, written by the app).
  ${If} $DeleteAppDataCheckboxState = 1
  ${AndIf} $UpdateMode <> 1
    ReadEnvStr $0 ProgramData
    ${If} $0 != ""
      RMDir /r "$0\sbypass"
    ${EndIf}
  ${EndIf}
!macroend
