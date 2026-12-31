# Vetores de teste das provas

Provas feitas por um servidor a sério, com chaves que só serviram para isto, e as
mesmas provas depois de alguém lhes mexer. Servem para testar outro conferidor
escrito a partir de [FORMATO_DAS_PROVAS.md](../../../docs/md/FORMATO_DAS_PROVAS.md).

| ficheiro | chave | o que é |
|---|---|---|
| `comprovante.json` | `chave.txt` | o comprovante de uma gravação |
| `pacote.json` | `chave.txt` | três registos contra o mesmo estado |
| `comprovante-cifrado.json` | `chave-cifrado.txt` | registo cifrado, com o conteúdo aberto |
| `comprovante-fechado.json` | `chave-cifrado.txt` | o mesmo, sem abrir o conteúdo |
| `continuacao.json` | `chave.txt` | 11 registos que continuam os 5 de `estado-antigo.txt` |
| `continuacao-com-troca.json` | `chave.txt` | 12 registos, depois de trocar a chave para `chave-nova.txt` |
| `testemunhado.json` | `chave-testemunhado.txt` | um registo contra um estado assinado também pelas duas de `testemunhas.txt` |
| `assinado.json` | `chave-assinado.txt` | um registo assinado por quem o enviou; a chave de quem inscreve está em `registadores.txt` |
| `assinado-duvidoso.json` | `chave-assinado.txt` | outro, com uma chave trocada e depois cancelada por desconfiança |

`adulterados/esperado.json` diz, para cada prova estragada, com que código tem de sair
o conferidor (1: não confere; 2: não se lê) e o que tem de dizer. Nenhuma pode passar.
