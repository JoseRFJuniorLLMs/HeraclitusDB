# HeraclitusDB v6.0.0

Traz tudo o que saiu até a [4.1.1](RELEASE_NOTES_v4.1.1.md) e na [5.0.0](RELEASE_NOTES_v5.0.0.md). As bases das
versões 3, 4 e 5 abrem sem conversão. Tudo o que é novo vem desligado ou roda à parte: quem não quiser nada
disto atualiza e continua como estava.

## O que há de novo

**Provas que não dependem só do servidor**

- **[Testemunhas](TESTEMUNHAS.md).** Outra instituição confere que o histórico só cresceu e assina o que viu,
  sem receber os dados. A prova de um registro passa a poder trazer a assinatura dela, e o
  `heraclitus-verify` pode exigir quantas quiser. O programa é o `heraclitus-witness`.
- **[Assinatura de quem envia](ASSINATURA_DE_AUTORIA.md).** Cada pessoa ou sistema assina com uma chave que só ele
  tem, e o servidor confere antes de gravar. Troca, perda e roubo de chave ficam no próprio histórico, e a
  prova diz de quem era a chave naquele momento. O programa é o `heraclitus-author`.
- **[Chave do servidor em um HSM](HSM.md)**, por PKCS#11, na edição completa. A chave nasce no equipamento e não
  sai dele.

**Integração**

- **[Entrega a outros sistemas](ENTREGA.md).** O `heraclitus-delivery` leva cada registro novo para um endereço
  HTTP ou para o PostgreSQL, em ordem, e só avança com a confirmação do outro lado. Retoma onde parou.
- **Subscrição do que já está no disco** (`durable`), para quem escreve o seu próprio leitor, por gRPC ou
  por HTTP.

**Privacidade**

- **[Dados que nem o servidor lê](DADOS_PRIVADOS.md).** O `heraclitus-private` cifra antes de enviar, e deixa
  procurar por campos e por palavras sem mandar ao servidor o que se procura.

**Operação**

- **[Reparo do disco](REPARO.md).** Em um cluster, um servidor que encontra um segmento estragado pede os
  registros aos outros e o refaz, sem parar. Com um servidor só, `heraclitus repair` faz o mesmo a partir de
  uma cópia de segurança. O segmento só entra se for exatamente o que tinha sido gravado.

## Quanta memória pede

O instalador liga a cifra em repouso. Nesta versão, com ela ligada, o índice das consultas por atributo fica
todo na memória, que **cresce com a base**. Sem cifra, ele vai para o disco e a memória tem teto. Medido com a
carga do PostgreSQL na 4.1.1, que tem o mesmo índice:

| Registros | Com cifra (padrão do instalador) | Sem cifra |
| --- | --- | --- |
| 2 milhões | 1,6 GB | 0,95 GB |
| 10 milhões | 7 a 8 GB, estimado | 1,4 GB |

Com cifra, use uma máquina de 8 GB até 5 milhões de registros e de 16 GB até 10 milhões. Acima disso, espere a
6.0.1, que põe o índice cifrado no disco.

## O que foi corrigido

- O servidor não terminava enquanto houvesse alguém a acompanhar os registros ao vivo, e o serviço esperava
  até ser encerrado à força. Nenhum dado se perdia.
- Uma troca da chave de assinatura interrompida no meio podia fazer o auditor acusar uma adulteração que não
  houve.
- Em um cluster, uma gravação muito perto de 64 MB fazia o grupo parar de aceitar gravações. Agora ela é
  recusada, com o motivo, e o grupo continua. Conteúdo desse tamanho vai pelos arquivos grandes em partes.
- Duas mudanças de usuários ao mesmo tempo podiam desfazer uma a outra sem aviso.
- Depois de restaurar uma cópia, as chaves podiam ficar legíveis para outros usuários da máquina.
- Uma regra de agentes com um erro de escrita no alvo era ignorada sem aviso, e podia liberar o que devia barrar.

## O que muda ao atualizar

- A plataforma testada e entregue é Linux, em x86-64. Esta versão não traz pacote para outros sistemas.
- O pacote traz mais quatro programas. Nenhum se inicia sozinho.
- O vigia do disco passa a tentar consertar o que encontra. `scrub_repair = false` faz com que só avise.
- Em um cluster com `transport = "grpc"`, os nós passam a aceitar uns dos outros pedidos de registros, só com
  mTLS ou dentro da mesma máquina. Atualize todos os nós antes de contar com o reparo automático.
- A entrega para um PostgreSQL em outra máquina exige TLS, como já faz a entrada. `sslmode=disable` no endereço
  de ligação desliga a exigência.
- Um arquivo de regras de agentes com um campo desconhecido ou um alvo mal escrito deixa de carregar, e a
  mensagem diz qual é. Confira o seu antes de atualizar.
- Os clientes das versões anteriores continuam funcionando.

Quem não ligar a assinatura de quem envia pode voltar à versão anterior sem converter a base. Quem a ligar
também abre a base na anterior, mas ela não confere as assinaturas nem as mostra.

## O que não foi testado

- Nenhum HSM físico. Os testes usam o SoftHSM, que é um programa.
- A testemunha segue o protocolo aberto C2SP, mas só foi testada com a nossa, e não com a de outro fabricante.
- A assinatura de quem envia não é qualificada nem usa certificado ICP-Brasil.
- A busca em dados cifrados não foi avaliada por um criptógrafo independente.
