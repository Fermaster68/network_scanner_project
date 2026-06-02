param(
  [string]$Cidr = "192.168.1.0/24",
  [string]$Ports = "22,80,443",
  [string]$OutDir = "results/raw"
)

$ErrorActionPreference = "Stop"
Set-Location -Path (Join-Path $PSScriptRoot "..")

Write-Host "[INFO] CIDR: $Cidr"
Write-Host "[INFO] PORTS: $Ports"
Write-Host "[INFO] OUT: $OutDir"

python src\network_scanner.py --cidr $Cidr --ports $Ports --out-dir $OutDir
