# BlackBox — Windows one-line installer (PowerShell)
# Usage (after publishing a GitHub release):
#   irm https://raw.githubusercontent.com/<OWNER>/blackbox/main/scripts/install.ps1 | iex
# Optional override:
#   $env:BLACKBOX_REPO = "owner/blackbox"; irm .../install.ps1 | iex

param(
  [string]$Repo = $(if ($env:BLACKBOX_REPO) { $env:BLACKBOX_REPO } else { "gabrielinnovares/blackbox" }),
  [int]$McpPort = 47821,
  [switch]$Silent
)

$ErrorActionPreference = "Stop"

Write-Host "`n  BlackBox Flight Recorder — Windows Installer`n" -ForegroundColor Green

if ($Repo -eq "OWNER/blackbox") {
  Write-Host "  [info] Set `$env:BLACKBOX_REPO = 'your-user/blackbox' once your GitHub repo is live." -ForegroundColor Yellow
  Write-Host "  [info] Local MCP endpoint: http://127.0.0.1:$McpPort/mcp" -ForegroundColor Cyan
  Write-Host "  [info] To build from this repo right now:" -ForegroundColor Gray
  Write-Host "         npm install && npm run tauri build`n" -ForegroundColor White
  exit 0
}

$apiUrl = "https://api.github.com/repos/$Repo/releases/latest"
Write-Host "  -> Checking latest release from $Repo..."
$release = Invoke-RestMethod -Uri $apiUrl -Headers @{ "User-Agent" = "blackbox-installer" }
$asset = $release.assets | Where-Object { $_.name -match "setup\.exe$" } | Select-Object -First 1

if (-not $asset) {
  throw "No NSIS setup.exe asset found in release $($release.tag_name)."
}

$tmpExe = Join-Path $env:TEMP $asset.name
Write-Host "  -> Downloading $($asset.name) ($($release.tag_name))..."
Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $tmpExe -UseBasicParsing

Write-Host "  -> Running installer..."
$argsList = if ($Silent) { @("/S") } else { @() }
Start-Process -FilePath $tmpExe -ArgumentList $argsList -Wait
Remove-Item $tmpExe -Force -ErrorAction SilentlyContinue

Write-Host "`n  Installed! Connect any AI agent via MCP:" -ForegroundColor Green
Write-Host "    URL:         http://127.0.0.1:$McpPort/mcp"
Write-Host "    Claude Code: claude mcp add --transport http blackbox http://127.0.0.1:$McpPort/mcp"
Write-Host "    Hermes/Codex/Gemini/Cursor/Grok: copy snippet in Settings -> MCP`n"
