param(
    [string]$EmlPath = (Join-Path $PSScriptRoot "..\samples\phishing_sample.eml")
)

$raw = Get-Content -Path $EmlPath -Raw
$lines = Get-Content -Path $EmlPath

Write-Host "=== EMAIL HEADER SUMMARY ==="
foreach ($prefix in @("From:", "Reply-To:", "Return-Path:", "To:", "Subject:", "Date:", "Message-ID:")) {
    $match = $lines | Where-Object { $_ -like "$prefix*" } | Select-Object -First 1
    Write-Host ($match)
}

Write-Host "`n=== AUTHENTICATION RESULTS ==="
$authBlock = [regex]::Match($raw, "(?s)Authentication-Results:.*?(?=\r?\nDate:)")
if ($authBlock.Success) { Write-Host $authBlock.Value.Trim() }

$ips = [regex]::Matches($raw, "\b(?:\d{1,3}\.){3}\d{1,3}\b") | ForEach-Object { $_.Value } | Select-Object -Unique
$urls = [regex]::Matches($raw, "https?://[^\s<>`"']+") | ForEach-Object { $_.Value } | Select-Object -Unique

Write-Host "`n=== DEFANGED IOCs ==="
foreach ($ip in $ips) { Write-Host ("IP: " + ($ip -replace "\.", "[.]")) }
foreach ($u in $urls) {
    $d = $u -replace "^https://", "hxxps://" -replace "^http://", "hxxp://" -replace "\.", "[.]"
    Write-Host ("URL: " + $d)
}

# Extract base64 attachment payload after Content-Transfer-Encoding: base64
$b64Match = [regex]::Match($raw, "(?s)Content-Transfer-Encoding:\s*base64\s*\r?\n\r?\n(.*?)\r?\n--BOUNDARY")
if ($b64Match.Success) {
    $cleanB64 = ($b64Match.Groups[1].Value -replace "\s+", "")
    $bytes = [Convert]::FromBase64String($cleanB64)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $hashBytes = $sha.ComputeHash($bytes)
    $hashHex = ([System.BitConverter]::ToString($hashBytes) -replace "-", "").ToLower()
    Write-Host "`n=== ATTACHMENTS ==="
    Write-Host "Filename: Account_Verification_Notice.html | Size: $($bytes.Length) bytes | SHA-256: $hashHex"
}
