# Monta o .zip de uma release a partir de programas já compilados.
#   montar-pacote.ps1 -Programas target\release -Versao 4.0.0 -Saida dist [-Completa]
param(
    [Parameter(Mandatory)][string]$Programas,
    [Parameter(Mandatory)][string]$Versao,
    [Parameter(Mandatory)][string]$Saida,
    [switch]$Completa
)
$ErrorActionPreference = 'Stop'
$raiz = Split-Path $PSScriptRoot -Parent
$v = 'v' + $Versao.TrimStart('v')
$nome = "heraclitus-$v-windows-x86_64$(if ($Completa) { '-completa' })"
$d = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path (Join-Path $d 'bin'), $Saida -Force | Out-Null
foreach ($p in 'heraclitus-service', 'heraclitus-server', 'heraclitus', 'heraclitus-verify', 'heraclitus-auditor', 'heraclitus-intake',
    'heraclitus-witness', 'heraclitus-author', 'heraclitus-delivery', 'heraclitus-private') {
    Copy-Item (Join-Path $Programas "$p.exe") (Join-Path $d 'bin')
}
foreach ($f in 'windows\instalar.ps1', 'packaging\heraclitus.toml', 'config.toml.example', 'LICENSE', 'SECURITY.md') { Copy-Item (Join-Path $raiz $f) $d }
Copy-Item (Join-Path $raiz "docs\md\RELEASE_NOTES_$v.md") (Join-Path $d 'RELEASE_NOTES.md')
$zip = Join-Path $Saida "$nome.zip"
Compress-Archive -Path (Join-Path $d '*') -DestinationPath $zip -Force
$soma = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllText((Join-Path (Resolve-Path $Saida) "$nome.zip.sha256"), "$soma  $nome.zip`n")
Remove-Item $d -Recurse -Force
Write-Output $zip
