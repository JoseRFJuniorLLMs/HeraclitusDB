# Testemunhas

Uma testemunha é outra instituição que confere, de minuto a minuto, que o histórico da sua base só
cresceu, e assina que o viu. A partir daí uma prova pode dizer mais do que "o servidor assinou isto":
diz que o estado foi visto por quem não depende do servidor, e a que horas.

Serve para um caso que a assinatura do servidor sozinha não resolve: quem controla o servidor e a
chave dele poderia mostrar um histórico a uma pessoa e outro a outra. A testemunha não assina dois
que se contradigam.

A testemunha **não vê os dados**. Recebe quantos registros há, um resumo criptográfico e a data.

É opcional. Sem testemunhas, nada muda.

## Do lado da testemunha

Um programa pequeno, `heraclitus-witness`, em um computador da outra instituição.

```
heraclitus-witness init --dir testemunha --name orgao.exemplo/testemunha
heraclitus-witness trust --dir testemunha --key @chave-da-base.txt
heraclitus-witness serve --dir testemunha --listen 127.0.0.1:7481
```

1. `init` cria a chave e mostra a parte pública. Entregue-a ao dono da base e a quem vai conferir provas.
2. `trust` diz que base testemunhar. A chave pública dela é a que o comando `heraclitus signing key`
   mostra; peça-a por um canal em que confie, e não ao próprio servidor.
3. `serve` responde aos pedidos. Para atender fora do computador, ponha um proxy com HTTPS à frente.

`heraclitus-witness status --dir testemunha` mostra o que já foi visto.

**Nunca restaure a pasta da testemunha de uma cópia antiga.** Ela esqueceria o que já viu e poderia
assinar um histórico que o contradiz. Se perder a pasta, comece outra testemunha, com outro nome.

Se a base trocar a chave de assinatura, a testemunha segue a troca sozinha.

## Do lado da base

O `collect` leva o estado às testemunhas e entrega as assinaturas ao servidor. Rode-o como serviço,
com uma credencial de papel `auditor`:

```
heraclitus-witness collect --server http://127.0.0.1:7474 --key @chave-da-base.txt \
    --token-file auditor.token --witnesses testemunhas.txt --need 2
```

`testemunhas.txt` tem uma testemunha por linha, com o endereço e a chave:

```
https://testemunha.orgao-a.exemplo  orgao-a.exemplo/testemunha+7aa56797+BC1y92aJ...
https://testemunha.orgao-b.exemplo  orgao-b.exemplo/testemunha+9fe33312+BI8k8kMk...
```

`--need` diz quantas bastam. Com três testemunhas e `--need 2`, uma pode estar fora do ar. Com
`--webhook`, avisa se uma testemunha disser que o histórico mudou ou se faltarem assinaturas por muito
tempo.

Em um cluster, cada servidor tem o seu histórico assinado: rode um `collect` para cada um.

## Pedir e conferir a prova

```
curl -X POST http://127.0.0.1:7475/v1/prove -H 'content-type: application/json' \
    -d '{"lsns": [1], "witnessed": true}' > prova.json
heraclitus-verify prova.json --key @chave-da-base.txt --witness @testemunhas.txt --need 2
```

Um registro recém-gravado só tem essa prova depois da recolha seguinte. Até lá o pedido responde
`unavailable`.

O auditor contínuo também pode exigir testemunhas:

```
heraclitus-auditor watch --server https://base.exemplo:7474 --key @chave-da-base.txt \
    --witnesses testemunhas.txt --need 2
```

## O que isto não prova

- Que o conteúdo é verdade. A testemunha não vê o conteúdo.
- Nada, se as testemunhas exigidas estiverem todas combinadas com o servidor. Escolha instituições que
  não dependam umas das outras.
- O que aconteceu antes da primeira assinatura da testemunha.

O protocolo é público ([tlog-witness](https://c2sp.org/tlog-witness)), e o
[formato das provas](FORMATO_DAS_PROVAS.md) está escrito por inteiro.
