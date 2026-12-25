# Windows (x64 & ARM64) installer for alpha-cassius/sentinel-sec (Cassius Studio)
$ErrorActionPreference = "Stop"

Write-Host "[Cassius Studio] Installing alpha-cassius/sentinel-sec on Windows ($env:PROCESSOR_ARCHITECTURE)..."
python -m pip install -e .

if (Get-Command ollama -ErrorAction SilentlyContinue) {
    Write-Host "Registering Ollama models..."
    if (Test-Path Modelfile) { ollama create alpha-cassius/sentinel-sec -f Modelfile }
    if (Test-Path Modelfile.fast) { ollama create alpha-cassius/sentinel-sec:fast -f Modelfile.fast }
} else {
    Write-Host "Ollama not detected; --no-llm deterministic & RAG audits are ready immediately."
}

python -m sentinel_sec env
Write-Host "Done! Try: sentinel-sec shell  OR  python -m sentinel_sec audit-app . --no-llm --format json"
