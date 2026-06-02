param(
  [string]$Cidr = "192.168.1.0/24",
  [string]$Ports = "22,80,443"
)

$ErrorActionPreference = "Stop"

Write-Host "[INFO] Comparacao com nmap"
nmap -sn $Cidr
Write-Host ""
nmap -sT -Pn -p $Ports $Cidr
