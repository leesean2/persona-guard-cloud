# Mint new HS256 tokens for the console deployment (Windows PowerShell 5.1 or later).
# The JWT secret is read from terraform.tfstate next to this script (the one that rendered the
# running VMs), so the tokens match the apps' JWT_SECRET. The user ids are fixed, so votes and
# reports of the same person keep the same id across renewals.
#
#   powershell -ExecutionPolicy Bypass -File .\mint-tokens.ps1
#       prints MEMBER, ANALYST1-3 (7 days) and ADMIN (24 hours)
#   powershell -ExecutionPolicy Bypass -File .\mint-tokens.ps1 -Out C:\work\pg-ops\solid-cloud-access.txt
#       replaces those KEY=token lines in that file (adds missing ones), other lines untouched
#
# Anyone holding the JWT secret can mint any role: keep terraform.tfstate and the token file
# private. Company SSO (OIDC) replaces these tokens in production.
param(
  [ValidateRange(1, 90)][int]$Days = 7,
  [ValidateRange(1, 168)][int]$AdminHours = 24,
  [string]$State = (Join-Path $PSScriptRoot 'terraform.tfstate'),
  [string]$Out = ''
)
$ErrorActionPreference = 'Stop'

if (-not (Test-Path $State)) { Write-Host "terraform.tfstate not found: $State"; exit 1 }
$tf = Get-Content -Raw -Encoding UTF8 $State | ConvertFrom-Json
$res = $tf.resources | Where-Object { $_.type -eq 'random_password' -and $_.name -eq 'jwt' } | Select-Object -First 1
if (-not $res) { Write-Host 'random_password.jwt is not in this state file'; exit 1 }
$secret = [string]$res.instances[0].attributes.result
if ($secret.Length -lt 32) { Write-Host 'JWT secret in the state file is missing or too short'; exit 1 }

function B64Url([byte[]]$bytes) {
  [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}
$utf8 = New-Object Text.UTF8Encoding $false
$hmac = New-Object System.Security.Cryptography.HMACSHA256
$hmac.Key = $utf8.GetBytes($secret)
$header = B64Url ($utf8.GetBytes('{"alg":"HS256","typ":"JWT"}'))
$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()

function Mint([string]$sub, [string]$role, [long]$seconds) {
  $exp = $now + $seconds
  $payload = B64Url ($utf8.GetBytes('{"sub":"' + $sub + '","role":"' + $role + '","name":"' + $role + '","exp":' + $exp + '}'))
  $sig = B64Url ($hmac.ComputeHash($utf8.GetBytes("$header.$payload")))
  return "$header.$payload.$sig"
}

$day = 86400
$tokens = [ordered]@{
  MEMBER   = Mint '11111111-1111-4111-8111-111111111111' 'MEMBER'  ($Days * $day)
  ANALYST1 = Mint '33333333-3333-4333-8333-333333333333' 'ANALYST' ($Days * $day)
  ANALYST2 = Mint '44444444-4444-4444-8444-444444444444' 'ANALYST' ($Days * $day)
  ANALYST3 = Mint '55555555-5555-4555-8555-555555555555' 'ANALYST' ($Days * $day)
  ADMIN    = Mint '22222222-2222-4222-8222-222222222222' 'ADMIN'   ($AdminHours * 3600)
}
$until = [DateTimeOffset]::FromUnixTimeSeconds($now).ToLocalTime()
$memberUntil = $until.AddDays($Days).ToString('yyyy-MM-dd HH:mm')
$adminUntil = $until.AddHours($AdminHours).ToString('yyyy-MM-dd HH:mm')

if (-not $Out) {
  foreach ($k in $tokens.Keys) { Write-Output "$k=$($tokens[$k])" }
  Write-Host "MEMBER/ANALYST valid until $memberUntil, ADMIN until $adminUntil (local time)"
  exit 0
}

$lines = @()
if (Test-Path $Out) { $lines = @(Get-Content -Encoding UTF8 $Out) }
$seen = @{}
$lines = @($lines | ForEach-Object {
  if ($_ -match '^(MEMBER|ANALYST1|ANALYST2|ANALYST3|ADMIN)=') { $seen[$Matches[1]] = $true; "$($Matches[1])=$($tokens[$Matches[1]])" } else { $_ }
})
foreach ($k in $tokens.Keys) { if (-not $seen[$k]) { $lines += "$k=$($tokens[$k])" } }
[IO.File]::WriteAllText($Out, (($lines -join "`r`n") + "`r`n"), $utf8)
Write-Host "Updated $Out"
Write-Host "MEMBER/ANALYST valid until $memberUntil, ADMIN until $adminUntil (local time)"
