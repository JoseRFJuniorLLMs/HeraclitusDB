# HeraclitusDB no Windows

Num PowerShell aberto como Administrador:

```powershell
irm https://github.com/JoseRFJuniorLLMs/HeraclitusDB/releases/latest/download/instalar.ps1 -OutFile "$env:TEMP\instalar.ps1"; powershell -ExecutionPolicy Bypass -File "$env:TEMP\instalar.ps1"
```

As opções escrevem-se no fim: `-Painel`, `-Completa`, `-Versao v6.0.0`,
`-Arquivo pacote.zip`, `-Remover`. `Get-Help .\instalar.ps1 -Full` explica cada uma.

O que fica, e onde:

- `C:\Program Files\HeraclitusDB`: os programas;
- `C:\ProgramData\HeraclitusDB`: `heraclitus.toml`, `credentials`, `data`, `logs`;
- o serviço `HeraclitusDB`, que arranca com o Windows e corre com a conta virtual
  `NT SERVICE\HeraclitusDB`. Essa conta escreve nos dados e no log, lê a
  configuração, e não lê os tokens.

```powershell
Get-Service HeraclitusDB
Restart-Service HeraclitusDB          # depois de mudar a configuração
Get-Content "$env:ProgramData\HeraclitusDB\logs\*" -Tail 30 -Wait
```

Cópias: `heraclitus backup`, com o serviço ligado. Ver
[docs/runbooks/backup.md](../docs/runbooks/backup.md).

## Compilar

```powershell
cargo build --release --locked -p heraclitus-server -p heraclitus-cli -p heraclitus-proof -p heraclitus-auditor -p heraclitus-intake -p heraclitus-witness -p heraclitus-author -p heraclitus-delivery -p heraclitus-private
.\windows\montar-pacote.ps1 -Programas target\release -Versao <versão> -Saida dist
.\windows\instalar.ps1 -Arquivo dist\<pacote>.zip
```

`test_instalar.ps1` instala, atualiza, copia, restaura e remove de verdade: só numa
máquina descartável.

## Uma base antiga em claro

Ligar `encryption_at_rest` não cifra o que já lá está. Com o serviço parado:

```powershell
heraclitus migrate-encrypt D:\base D:\base-cifrada
```

A origem fica como estava; o destino tem de ser novo.
