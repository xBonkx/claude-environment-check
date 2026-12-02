Unicode true
RequestExecutionLevel user
Name "Проверка среды Claude (неофициальная)"
OutFile "..\..\build\bin\ClaudeEnvironmentCheck-Setup-unsigned.exe"
InstallDir "$LOCALAPPDATA\Programs\ClaudeEnvironmentCheck"
SetCompressor /SOLID lzma

Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

LoadLanguageFile "${NSISDIR}\Contrib\Language files\Russian.nlf"

Section "Установка"
  ; Закрываем работающую копию перед заменой исполняемого файла.
  nsExec::ExecToLog 'taskkill /F /IM ClaudeEnvironmentCheck.exe'
  Pop $0
  Sleep 800
  SetOutPath "$INSTDIR"
  File "..\..\build\bin\ClaudeEnvironmentCheck.exe"
  File "..\..\build\bin\claude-env-check.exe"
  File "..\..\README.md"
  File "..\..\LICENSE"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateDirectory "$SMPROGRAMS\Проверка среды Claude"
  CreateShortcut "$SMPROGRAMS\Проверка среды Claude\Проверка среды Claude.lnk" "$INSTDIR\ClaudeEnvironmentCheck.exe"
  CreateShortcut "$SMPROGRAMS\Проверка среды Claude\Удаление.lnk" "$INSTDIR\Uninstall.exe"
SectionEnd

Section "Uninstall"
  Delete "$INSTDIR\ClaudeEnvironmentCheck.exe"
  Delete "$INSTDIR\claude-env-check.exe"
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir /r "$SMPROGRAMS\Проверка среды Claude"
  RMDir "$INSTDIR"
SectionEnd

