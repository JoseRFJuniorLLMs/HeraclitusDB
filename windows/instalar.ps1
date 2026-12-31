<#
.SYNOPSIS
    Instala, atualiza ou remove o HeraclitusDB como serviço do Windows.

.DESCRIPTION
    Numa janela do PowerShell aberta como Administrador:

        irm https://github.com/JoseRFJuniorLLMs/HeraclitusDB/releases/latest/download/instalar.ps1 -OutFile "$env:TEMP\instalar.ps1"; powershell -ExecutionPolicy Bypass -File "$env:TEMP\instalar.ps1"

    As opções abaixo escrevem-se no fim do comando, por exemplo -Painel.

    Instala a edição de núcleo, atendendo só esta máquina, com cifra em repouso e
    credenciais criadas na hora. O serviço corre com uma conta virtual sem
    privilégios. Rodar de novo atualiza os programas e não toca nos dados, na
    configuração nem nas credenciais.

.PARAMETER Completa
    A edição com os módulos opcionais (desligados até a configuração os ligar).
.PARAMETER Painel
    Liga o painel em http://127.0.0.1:7475/painel.
.PARAMETER Versao
    Em vez da mais recente, por exemplo v6.0.0.
.PARAMETER Arquivo
    Um .zip já baixado, sem rede. O .sha256 ao lado é conferido.
.PARAMETER Remover
    Tira o serviço e os programas; os dados e as credenciais ficam.
#>
[CmdletBinding()]
param(
    [switch]$Completa,
    [switch]$Painel,
    [string]$Versao,
    [string]$Arquivo,
    [switch]$Remover
)

$ErrorActionPreference = 'Stop'
# A barra de progresso do Invoke-WebRequest no PowerShell 5.1 torna-o muito lento.
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$repo = 'https://github.com/JoseRFJuniorLLMs/HeraclitusDB'
$servico = 'HeraclitusDB'
$conta = "NT SERVICE\$servico"
$programas = 'heraclitus-service', 'heraclitus-server', 'heraclitus', 'heraclitus-verify', 'heraclitus-auditor', 'heraclitus-intake'
# Os pacotes antes da versão 6 não os trazem.
$desdeA6 = 'heraclitus-witness', 'heraclitus-author', 'heraclitus-delivery', 'heraclitus-private'
$bin = Join-Path $env:ProgramFiles 'HeraclitusDB'
$base = Join-Path $env:ProgramData 'HeraclitusDB'
$dados = Join-Path $base 'data'
$logs = Join-Path $base 'logs'
$conf = Join-Path $base 'heraclitus.toml'
$cred = Join-Path $base 'credentials'
$servicoExe = Join-Path $bin 'heraclitus-service.exe'

function Invoke-Programa([string]$Exe, [string[]]$Argumentos) {
    # No PowerShell 5.1, com 'Stop', a primeira linha no stderr já seria um erro.
    $ErrorActionPreference = 'Continue'
    $saida = & $Exe @Argumentos 2>&1
    if ($LASTEXITCODE -ne 0) { throw "$([IO.Path]::GetFileName($Exe)) $($Argumentos[0]): $($saida | Out-String)" }
}

$quem = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $quem.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Abra o PowerShell como Administrador e rode o comando de novo.'
}

$instalado = Get-CimInstance Win32_Service -Filter "Name='$servico'"
if ($instalado -and $instalado.PathName.Trim('"') -ne $servicoExe) {
    throw "Já existe um serviço $servico em $($instalado.PathName), instalado de outra forma. " +
        'O guia de migração diz como passar os dados dele para cá; nada foi alterado.'
}

if ($Remover) {
    if ($instalado) {
        Stop-Service $servico
        Invoke-Programa $servicoExe @('uninstall')
    }
    foreach ($p in $programas + $desdeA6) {
        Remove-Item -LiteralPath (Join-Path $bin "$p.exe"), (Join-Path $bin "$p.anterior.exe") -Force -ErrorAction SilentlyContinue
    }
    Write-Host 'Serviço e programas removidos. Ficaram:'
    Write-Host "  $dados  os dados e as chaves da cifra"
    Write-Host "  $base  a configuração e as credenciais"
    return
}

$doAmbiente = @([Environment]::GetEnvironmentVariables('Machine').Keys | Where-Object { $_ -like 'HERACLITUS_*' })
if ($doAmbiente.Count -gt 0) {
    Write-Warning "Estas variáveis da máquina mandam mais do que o arquivo de configuração: $($doAmbiente -join ', ')"
}

$tmp = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    # ── O pacote ─────────────────────────────────────────────────────────────
    $zip = Join-Path $tmp 'pacote.zip'
    $somaDe = Join-Path $tmp 'pacote.sha256'
    if ($Arquivo) {
        Copy-Item -LiteralPath $Arquivo -Destination $zip
        if (Test-Path -LiteralPath "$Arquivo.sha256") { Copy-Item -LiteralPath "$Arquivo.sha256" -Destination $somaDe }
    } else {
        if (-not $Versao) {
            $Versao = (Invoke-RestMethod 'https://api.github.com/repos/JoseRFJuniorLLMs/HeraclitusDB/releases/latest').tag_name
        }
        $Versao = 'v' + $Versao.TrimStart('v')
        $nome = "heraclitus-$Versao-windows-x86_64$(if ($Completa) { '-completa' }).zip"
        Write-Host "Baixando $nome"
        Invoke-WebRequest -UseBasicParsing "$repo/releases/download/$Versao/$nome" -OutFile $zip
        Invoke-WebRequest -UseBasicParsing "$repo/releases/download/$Versao/$nome.sha256" -OutFile $somaDe
    }
    if (Test-Path -LiteralPath $somaDe) {
        $esperada = ((Get-Content -LiteralPath $somaDe -Raw).Trim() -split '\s+')[0]
        if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $esperada) {
            throw 'O pacote não confere com a soma de verificação; nada foi instalado.'
        }
    }
    $pacote = Join-Path $tmp 'p'
    Expand-Archive -LiteralPath $zip -DestinationPath $pacote
    foreach ($p in $programas) {
        if (-not (Test-Path -LiteralPath (Join-Path $pacote "bin\$p.exe"))) { throw "O pacote não traz $p.exe; nada foi instalado." }
    }
    $programas += @($desdeA6 | Where-Object { Test-Path -LiteralPath (Join-Path $pacote "bin\$_.exe") })
    $versaoNova = (& (Join-Path $pacote 'bin\heraclitus-server.exe') --version | Out-String).Trim() -replace ' \(.*', ''
    if ($LASTEXITCODE -ne 0) { throw 'O programa não roda neste Windows; nada foi instalado.' }

    # ── Os programas ─────────────────────────────────────────────────────────
    if ($instalado) { Stop-Service $servico }
    New-Item -ItemType Directory -Path $bin, $base, $dados, $logs -Force | Out-Null
    foreach ($p in $programas) {
        $alvo = Join-Path $bin "$p.exe"
        if (Test-Path -LiteralPath $alvo) { Move-Item -LiteralPath $alvo -Destination (Join-Path $bin "$p.anterior.exe") -Force }
        Copy-Item -LiteralPath (Join-Path $pacote "bin\$p.exe") -Destination $alvo
    }

    # ── Credenciais e configuração, só na primeira vez ───────────────────────
    # As permissões vêm antes dos segredos: administradores, o sistema, e a conta
    # do serviço, que só escreve nos dados e no log. Registar o serviço é o que
    # faz a conta existir.
    if (-not $instalado) { Invoke-Programa $servicoExe @('install') }
    Invoke-Programa 'icacls.exe' @($base, '/inheritance:r', '/grant:r', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F', "${conta}:(RX)", '/Q')
    foreach ($d in $dados, $logs) { Invoke-Programa 'icacls.exe' @($d, '/grant:r', "${conta}:(OI)(CI)M", '/Q') }
    if (-not (Test-Path -LiteralPath $cred)) { Invoke-Programa (Join-Path $bin 'heraclitus.exe') @('init-credentials', $cred) }
    # A conta lê os resumos, não os tokens.
    Invoke-Programa 'icacls.exe' @($cred, '/grant:r', "${conta}:(RX)", '/Q')
    Invoke-Programa 'icacls.exe' @((Join-Path $cred 'credentials.json'), '/grant:r', "${conta}:(R)", '/Q')

    $primeira = -not (Test-Path -LiteralPath $conf)
    if ($primeira) {
        # As datas sem fuso leem-se na hora desta máquina, se ela for a mesma o ano
        # todo. Onde há horário de verão fica UTC.
        $zona = [TimeZoneInfo]::Local
        $jan = $zona.GetUtcOffset([DateTime]'2026-01-15')
        $fuso = 'Z'
        if ($jan -eq $zona.GetUtcOffset([DateTime]'2026-07-15') -and $jan -ne [TimeSpan]::Zero) {
            $fuso = $(if ($jan -lt [TimeSpan]::Zero) { '-' } else { '+' }) + $jan.ToString('hh\:mm')
        }
        $texto = [IO.File]::ReadAllText((Join-Path $pacote 'heraclitus.toml'))
        $texto = $texto -replace '(?m)^data_dir = .*$', "data_dir = '$dados'"
        $texto = $texto -replace '(?m)^credentials_file = .*$', "credentials_file = '$(Join-Path $cred 'credentials.json')'"
        $texto = $texto -replace '(?m)^default_utc_offset = .*$', "default_utc_offset = `"$fuso`""
        $texto = $texto -replace '/etc/heraclitusdb/tls/', 'C:/ProgramData/HeraclitusDB/tls/'
    } else {
        $texto = [IO.File]::ReadAllText($conf)
    }
    if ($Painel) {
        if ($texto -match '(?m)^panel = ') { $texto = $texto -replace '(?m)^panel = .*$', 'panel = true' } else { $texto = "panel = true`r`n$texto" }
    }
    # Sem BOM: o Set-Content do PowerShell 5.1 punha um, e o TOML não o aceita.
    [IO.File]::WriteAllText($conf, $texto)
    Invoke-Programa 'icacls.exe' @($conf, '/grant:r', "${conta}:(R)", '/Q')

    # Se o processo cair, o Windows volta a iniciá-lo.
    Invoke-Programa 'sc.exe' @('failure', $servico, 'reset=', '86400', 'actions=', 'restart/2000/restart/10000/restart/60000')

    # ── Arranque ─────────────────────────────────────────────────────────────
    try {
        Start-Service $servico
    } catch {
        Get-ChildItem -LiteralPath $logs | Sort-Object LastWriteTime | Select-Object -Last 1 | Get-Content -Tail 20 | Write-Host
        if (-not $primeira) { Write-Host "Os programas de antes estão em $bin, com o final .anterior.exe." }
        throw "O serviço não iniciou: $($_.Exception.Message)"
    }
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "$versaoNova instalado e em funcionamento."
Write-Host ''
Write-Host '  gRPC          127.0.0.1:7474'
Write-Host '  HTTP          http://127.0.0.1:7475'
if ($texto -match '(?m)^panel = true') { Write-Host '  Painel        http://127.0.0.1:7475/painel' }
Write-Host "  Programas     $bin"
Write-Host "  Configuração  $conf"
Write-Host "  Credenciais   $cred (admin.token e writer.token)"
Write-Host "  Log           $logs"
if ($primeira) {
    Write-Host ''
    Write-Host 'Guarde uma cópia das chaves da cifra fora desta máquina, longe da cópia dos dados:'
    Write-Host "  & '$(Join-Path $bin 'heraclitus.exe')' backup keys '$dados' --to DESTINO"
    Write-Host 'Sem elas o conteúdo não se lê.'
}
