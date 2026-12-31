# Backup

Um backup só vale depois de um restore testado. Este runbook termina em
[restore.md](restore.md).

## Duas cópias, em dois sítios

| cópia | comando | o que leva |
|---|---|---|
| os dados | `heraclitus backup create` | o log, os catálogos, os recibos |
| as chaves | `heraclitus backup keys` | a cifra de cada titular e a assinatura da base |

Nunca vão juntas, e o programa recusa pô-las na mesma pasta. Quem tem as duas lê
o conteúdo todo. E uma chave destruída a pedido de um titular voltaria com a
cópia dos dados, o que desfazia o apagamento.

Ficam de fora os índices e o estado do consenso, que se refazem.

## Fazer

Com o servidor ligado ou parado; as gravações não esperam pela cópia.

```bash
heraclitus backup create $DATA --to /copias/dados --incremental   # ESCREVE
heraclitus backup keys   $DATA --to /cofre/chaves                 # ESCREVE
```

Cada execução cria uma pasta nova, com data e hora, e um manifesto com o resumo
de cada ficheiro. Com `--incremental`, os ficheiros que não mudaram ocupam disco
uma vez só, por ligações do sistema de ficheiros: cada cópia continua completa, e
apagar uma antiga não estraga as novas. Exige que as cópias fiquem no mesmo volume.

Num cluster, copie um nó de cada vez; qualquer um serve.

## Conferir

```bash
heraclitus backup verify /copias/dados/<cópia>
```

Confere os resumos e relê o log copiado, registro a registro. Uma cópia que não
passa não serve: deite-a fora e repita. Se a mandar para outro sítio, confira
outra vez lá.

## Guardar também um estado assinado

O estado assinado diz quantos registros havia e a raiz deles. Guardado fora do
servidor, é o que mostra, meses depois, que a cópia reposta não perdeu nem trocou
nada. O `heraclitus-auditor` já o guarda no seu `heraclitus-auditor.json`.

## Quando

| o quê | de quanto em quanto tempo |
|---|---|
| cópia dos dados, incremental | todos os dias, ou de hora a hora |
| cópia das chaves | todos os dias, e depois de cada apagamento |
| `backup verify` | em cada cópia |
| restore de ensaio, até responder a uma consulta | todos os meses |

Linux, com o `cron`:

```text
0 2 * * *  root  heraclitus backup create /var/lib/heraclitusdb --to /copias/dados --incremental
```

Windows, com o Agendador de Tarefas:

```powershell
$h = "$env:ProgramFiles\HeraclitusDB\heraclitus.exe"
$a = New-ScheduledTaskAction -Execute $h -Argument "backup create `"$env:ProgramData\HeraclitusDB\data`" --to E:\copias\dados --incremental"
Register-ScheduledTask HeraclitusBackup -Action $a -Trigger (New-ScheduledTaskTrigger -Daily -At 2am) -User SYSTEM
```

## O que ainda não existe

O servidor não mede a idade da última cópia. O aviso de cópia atrasada tem de vir
de fora: uma tarefa que olhe para a data da pasta mais recente.
