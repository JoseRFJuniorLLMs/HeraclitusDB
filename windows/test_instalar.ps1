# Instala um pacote de verdade, como serviço, e confere o que ficou. Só numa
# máquina descartável, como a da CI: remove o serviço no fim.
param([Parameter(Mandatory)][string]$Pacote)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$instalar = Join-Path $PSScriptRoot 'instalar.ps1'
$url = 'http://127.0.0.1:7475'
$base = Join-Path $env:ProgramData 'HeraclitusDB'

function Assert-Igual($Veio, $Esperado, [string]$Oque) { if ("$Veio" -ne "$Esperado") { throw "${Oque}: esperava $Esperado, veio $Veio" } }
function Get-Codigo([string]$Caminho, [hashtable]$Cabecalhos = @{}, [string]$Corpo) {
    $p = @{ Uri = "$url$Caminho"; Headers = $Cabecalhos; UseBasicParsing = $true; TimeoutSec = 10 }
    if ($Corpo) { $p.Method = 'Post'; $p.ContentType = 'application/json'; $p.Body = [Text.Encoding]::UTF8.GetBytes($Corpo) }
    try { [int](Invoke-WebRequest @p).StatusCode } catch { if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { 0 } }
}
function Wait-Servidor { foreach ($i in 1..150) { if ((Get-Codigo '/healthz') -eq 200) { return }; Start-Sleep -Milliseconds 200 }; throw 'o servidor não respondeu' }

& $instalar -Arquivo $Pacote
Wait-Servidor
Assert-Igual (Get-CimInstance Win32_Service -Filter "Name='HeraclitusDB'").StartName 'NT SERVICE\HeraclitusDB' 'conta do serviço'
Assert-Igual (Get-Codigo '/v1/state') 401 'sem credencial'
Assert-Igual (Get-Codigo '/painel') 401 'painel fechado por omissão'
$w = @{ Authorization = 'Bearer ' + [IO.File]::ReadAllText("$base\credentials\writer.token") }
Assert-Igual (Get-Codigo '/v1/events' $w '{"agent_id":"protocolo","kind":"Oficio","content":"segredo do ofício","attrs":{"doc_id":"of-1"}}') 201 'gravar'
$acl = (icacls.exe "$base\credentials\admin.token" | Out-String)
if ($acl -match 'NT SERVICE' -or $acl -match 'Users|Todos|Everyone') { throw "o token de administração está à vista: $acl" }
Write-Host 'ok: serviço instalado, fechado e com conta própria'

$antes = Get-FileHash "$base\credentials\credentials.json"
& $instalar -Arquivo $Pacote -Painel
Wait-Servidor
Assert-Igual (Get-FileHash "$base\credentials\credentials.json").Hash $antes.Hash 'credenciais'
Assert-Igual (Get-Codigo '/painel') 200 'painel ligado depois'
$a = @{ Authorization = 'Bearer ' + [IO.File]::ReadAllText("$base\credentials\admin.token") }
$r = Invoke-RestMethod "$url/v1/query" -Method Post -Headers $a -ContentType 'application/json' -Body '{"gql":"HISTORY(\"of-1\")"}'
Assert-Igual $r.total_versions 1 'registro depois da atualização'
Write-Host 'ok: atualizado sem tocar nos dados'

# Cópia com o serviço ligado, conferida e restaurada.
$cli = Join-Path $env:ProgramFiles 'HeraclitusDB\heraclitus.exe'
$t = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString())
New-Item -ItemType Directory $t | Out-Null
& $cli backup create "$base\data" --to "$t\copias"; if ($LASTEXITCODE -ne 0) { throw 'backup create' }
& $cli backup keys "$base\data" --to "$t\chaves"; if ($LASTEXITCODE -ne 0) { throw 'backup keys' }
$copia = @(Get-ChildItem "$t\copias" -Directory)[0].FullName
& $cli backup verify $copia; if ($LASTEXITCODE -ne 0) { throw 'backup verify' }
$chaves = @(Get-ChildItem "$t\chaves" -Directory)
$chaves = if ($chaves.Count -gt 0 -and (Test-Path (Join-Path $chaves[0].FullName 'manifest.json'))) { $chaves[0].FullName } else { "$t\chaves" }
& $cli backup restore $copia --to "$t\nova" --keys $chaves --erasures-from "$base\data\keys"; if ($LASTEXITCODE -ne 0) { throw 'backup restore' }
Write-Host 'ok: cópia com o serviço ligado, conferida e restaurada'

& $instalar -Remover
if (Get-Service HeraclitusDB -ErrorAction SilentlyContinue) { throw 'o serviço ficou' }
if (-not (Test-Path "$base\data\log")) { throw 'a remoção levou os dados' }
Write-Host 'ok: removido, com os dados no sítio'
