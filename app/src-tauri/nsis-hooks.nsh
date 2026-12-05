!macro NSIS_HOOK_POSTINSTALL
  WriteRegStr HKCU "Environment" "OLLAMA_HOST" "127.0.0.1:11434"
  WriteRegStr HKCU "Environment" "OLLAMA_KEEP_ALIVE" "5m"
  WriteRegStr HKCU "Environment" "OLLAMA_NUM_PARALLEL" "1"
  WriteRegStr HKCU "Environment" "OLLAMA_MAX_LOADED_MODELS" "1"
  WriteRegStr HKCU "Environment" "OLLAMA_NO_CLOUD" "1"
!macroend
