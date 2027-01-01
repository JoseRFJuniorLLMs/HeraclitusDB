# Restore

Repor a partir de uma cópia, e provar que ficou reposto.

## Antes

1. **Reponha para uma pasta nova.** O programa recusa escrever numa que exista:
   a base estragada ainda pode ser a melhor cópia que há.
2. Tenha as duas metades, os dados e as chaves ([backup.md](backup.md)), e a cópia
   **mais recente** das chaves, mesmo que os dados sejam mais antigos.
3. Comece a contar o tempo. O RTO acaba no serviço validado, e não quando o
   processo arranca.

## Repor

```bash
heraclitus backup verify  /copias/dados/<cópia>
heraclitus backup restore /copias/dados/<cópia> --to /var/lib/heraclitusdb-novo \
    --keys /cofre/chaves/<cópia> --erasures-from /cofre/chaves/<a mais recente> \
    --state estado.txt --key @state.pub                            # ESCREVE
```

`--erasures-from` mantém apagado quem foi apagado depois da cópia. Se o log diz que
um titular foi apagado e a chave dele vem na cópia, o restore para; só segue com
`--accept-older-keys`, que é assumir que esse conteúdo volta a ler-se.

`--state` recusa uma cópia que não contenha o estado assinado que alguém guardou.

Depois aponte `data_dir` para a pasta nova e arranque.

## Provar

| o quê | como | falhar quer dizer |
|---|---|---|
| tudo o que está no disco | `heraclitus verify $DATA` | ficheiro estragado |
| armazenamento | `heraclitus storage doctor $DATA` | catálogo e ficheiros não batem |
| não falta nada | `heraclitus-auditor check`, com o estado de antes | histórico encolhido ou trocado |
| recibos de carimbo | `heraclitus verify-receipts $DATA` | cadeia jurídica partida |
| lê-se | uma consulta de um registro conhecido | faltam as chaves |
| grava-se | uma gravação de ensaio | arrancou, mas não serve |

Um `[key missing]` no conteúdo é uma chave que não foi reposta. Um `[shredded]` é
um titular apagado, e é o que deve aparecer.

## Índices

Não vêm na cópia: o servidor refá-los a partir do log no primeiro arranque, que por
isso demora mais. Os dos segmentos comprimidos também se refazem à mão com
`heraclitus rebuild-index $DATA`.

## Num cluster

A cópia de um nó repõe um nó. O estado do consenso não vem nela, de propósito: um
nó reposto com votos antigos podia votar duas vezes. Para trocar um nó, ver
[node-replacement.md](node-replacement.md); se o cluster todo se perdeu, ver
[disaster-recovery.md](disaster-recovery.md).

## Registrar

Escreva os dois números **medidos**:

- **RPO**: entre o último registro reposto e o último que existia;
- **RTO**: desde o início até a tabela acima passar.

Para ensaiar numa máquina vazia, com a evidência selada:

```powershell
./qa/qualification/harness/Invoke-Q6Restore.ps1 -SourceDataDirectory <...> -BackupRoot <...> -RestoreDestination <...> -HeraclitusCli <...> -ServeProbeProgram <...> -EvidenceDirectory <...>
```

## Cópias feitas pela versão 3

As do antigo `heraclitus-backup.ps1` são cópias simples: a base está na pasta `data`
lá dentro. Copie-a para uma pasta nova, junte as chaves em `keys/`, e siga a partir
de "Provar".
