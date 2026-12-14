!macro NSIS_HOOK_PREINSTALL
  ; Stop a running sbypass and its engine so files can be replaced
  nsExec::Exec 'taskkill /F /IM sbypass.exe /T'
  nsExec::Exec 'taskkill /F /IM sbypass-engine.exe'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::Exec 'taskkill /F /IM sbypass.exe /T'
  nsExec::Exec 'taskkill /F /IM sbypass-engine.exe'
  ; Real uninstall only (not when an update runs the old uninstaller):
  ; remove the autostart task. Settings in ProgramData are kept.
  ${If} $UpdateMode <> 1
    nsExec::Exec 'schtasks /Delete /TN sbypass_AutoStart /F'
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
