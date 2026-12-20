# Installs dlm and dlm-relay from the latest release, after checking them against SHA256SUMS.
#
#   irm https://raw.githubusercontent.com/Detectline/detectline-messenger/main/install.ps1 | iex
#
# $env:DLM_VERSION picks a release, $env:DLM_INSTALL_DIR picks the folder.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$repo = 'Detectline/detectline-messenger'
$dir = if ($env:DLM_INSTALL_DIR) { $env:DLM_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\dlm' }
$version = $env:DLM_VERSION
if (-not $version) {
    $version = (Invoke-RestMethod "https://api.github.com/repos/$repo/releases/latest").tag_name
}

$name = "dlm-$version-windows-x86_64"
$url = "https://github.com/$repo/releases/download/$version"
$tmp = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null

try {
    Write-Host "Downloading Detectline Messenger $version for Windows"
    Invoke-WebRequest "$url/$name.zip" -OutFile "$tmp\$name.zip"
    Invoke-WebRequest "$url/SHA256SUMS" -OutFile "$tmp\SHA256SUMS"

    $line = Get-Content "$tmp\SHA256SUMS" | Where-Object { $_ -match " $([regex]::Escape("$name.zip"))$" }
    if (-not $line) { throw "$name.zip isn't listed in SHA256SUMS" }
    $expected = ($line -split ' ')[0]
    $actual = (Get-FileHash "$tmp\$name.zip" -Algorithm SHA256).Hash.ToLower()
    if ($actual -ne $expected) { throw 'Checksum mismatch, nothing was installed' }

    Expand-Archive "$tmp\$name.zip" -DestinationPath $tmp
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    Copy-Item "$tmp\$name\dlm.exe", "$tmp\$name\dlm-relay.exe" -Destination $dir -Force
    Write-Host "Installed dlm and dlm-relay to $dir"

    $path = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (($path -split ';') -notcontains $dir) {
        [Environment]::SetEnvironmentVariable('Path', "$path;$dir", 'User')
        Write-Host 'Added it to your PATH. Open a new terminal to use it.'
    }
    Write-Host 'Start it with: dlm --relay <relay address>'
}
finally {
    Remove-Item -Recurse -Force $tmp
}
