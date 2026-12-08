!macro NSIS_HOOK_PREINSTALL
  ; Remove unlocked stale backup DLLs left from previous upgrades
  Delete "$INSTDIR\resources\hook_x64.dll*.old"
  Delete "$INSTDIR\resources\hook_x86.dll*.old"

  ; Rename locked hook DLLs aside so upgrading never fails while proxied apps are still running
  ${If} ${FileExists} "$INSTDIR\resources\hook_x64.dll"
    Delete "$INSTDIR\resources\hook_x64.dll"
    ${If} ${FileExists} "$INSTDIR\resources\hook_x64.dll"
      System::Call 'kernel32::GetTickCount()i.r0'
      Rename "$INSTDIR\resources\hook_x64.dll" "$INSTDIR\resources\hook_x64.dll.$0.old"
      Delete /REBOOTOK "$INSTDIR\resources\hook_x64.dll.$0.old"
    ${EndIf}
  ${EndIf}

  ${If} ${FileExists} "$INSTDIR\resources\hook_x86.dll"
    Delete "$INSTDIR\resources\hook_x86.dll"
    ${If} ${FileExists} "$INSTDIR\resources\hook_x86.dll"
      System::Call 'kernel32::GetTickCount()i.r0'
      Rename "$INSTDIR\resources\hook_x86.dll" "$INSTDIR\resources\hook_x86.dll.$0.old"
      Delete /REBOOTOK "$INSTDIR\resources\hook_x86.dll.$0.old"
    ${EndIf}
  ${EndIf}
!macroend
