; Stop a running sbypass and its engine so files can be replaced. The app goes first, or it would restart the engine.
; Never add /T: an update starts this installer as a child of sbypass.exe, so killing the tree of an app
; that is still exiting would kill the installer too.
!macro SBYPASS_STOP
  nsExec::Exec 'taskkill /F /IM sbypass.exe'
  Pop $0
  nsExec::Exec 'taskkill /F /IM sbypass-engine.exe'
  Pop $0
!macroend

!macro NSIS_HOOK_PREINSTALL
  !insertmacro SBYPASS_STOP
  ; Windows keeps the WinDivert driver loaded after the engine exits, which locks its file until a restart.
  ; A locked file can still be renamed: move it aside and leave a replaceable copy, so extraction does not stop
  ; with a "cannot open file" prompt. The service is shared with other tools, so it is not stopped here.
  ${If} ${FileExists} "$INSTDIR\engine\WinDivert64.sys"
    ClearErrors
    FileOpen $0 "$INSTDIR\engine\WinDivert64.sys" a
    ${If} ${Errors}
      GetTempFileName $0 "$INSTDIR\engine"
      Delete $0
      ClearErrors
      Rename "$INSTDIR\engine\WinDivert64.sys" $0
      ${IfNot} ${Errors}
        CopyFiles /SILENT /FILESONLY $0 "$INSTDIR\engine\WinDivert64.sys"
        Delete /REBOOTOK $0
      ${EndIf}
    ${Else}
      FileClose $0
    ${EndIf}
    ClearErrors
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro SBYPASS_STOP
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
