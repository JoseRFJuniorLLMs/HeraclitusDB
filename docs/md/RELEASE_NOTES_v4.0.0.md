# HeraclitusDB v4.0.0

Data: 2026-12-31. Recomendamos a atualização a todos. Quem vem da versão 3 deve ler antes o
[guia de migração](MIGRACAO_v4.md): a base abre sem conversão, mas alguns padrões mudaram.

## O que há de novo

**Provas**

- **Comprovante na hora.** Uma gravação pode devolver o registro, o caminho dele até a raiz do
  histórico inteiro e o estado assinado pelo servidor. Antes a prova só existia depois de o
  segmento ser fechado.
- **Conferidor independente**, o `heraclitus-verify`: um programa pequeno, sem código do banco, que
  confere sem rede e sem a base. O [formato das provas](FORMATO_DAS_PROVAS.md) está escrito por
  inteiro, com exemplos bons e adulterados.
- **Estado assinado** do histórico, com troca de chave que os clientes seguem sozinhos.
- **Auditor contínuo**, o `heraclitus-auditor`: roda em outra máquina e avisa se o histórico
  encolher, mudar ou for mostrado diferente a pessoas diferentes.

**Gravação**

- **Lote tudo ou nada**, que uma queda não deixa pela metade.
- **Gravação com condição:** só grava se o documento não mudou desde que foi lido.
- **Entrada por HTTP**, com fila em disco, e **a partir do PostgreSQL**, tabela por tabela
  (`heraclitus-intake`). Quem instalou a captura do PostgreSQL com uma versão de teste da 4 deve
  rodar de novo o SQL de `heraclitus-intake postgres-sql`, que cria um índice na tabela de saída.

**Consulta**

- **`HISTORY`:** todas as versões de um documento, em ordem, com a prova de cada uma.
- **Duas datas:** `VALID AT` para quando o fato valeu, `AS OF` para quando se soube. As datas se
  escrevem como datas.

**Acesso e operação**

- **Alcance por órgão, processo ou qualquer atributo** em cada credencial, e registro de quem foi
  barrado.
- **Pseudônimos** para o titular dos dados, no cliente Python e na entrada de dados, no lugar do CPF.
- **Limites por cliente** de conexões e pedidos.
- **Cópia de segurança com o banco ligado**, completa ou incremental, em Linux e Windows.
- **Vigia interno,** que relê o disco aos poucos e avisa quando um byte mudou.
- **Painel** de leitura, opcional.
- **Instalação por um comando** em Linux e Windows, com as credenciais criadas e a cifra ligada.
- **Duas edições.** O núcleo é a padrão, menor. Busca, grafo, segurança, agentes e replicação ficam
  na completa, e cada um só liga se a configuração pedir.

## O que foi corrigido

- Uma queda de energia podia deixar o fim do log ilegível e impedir o servidor de iniciar. Ele agora
  distingue o que nunca foi confirmado, que separa, do que foi confirmado, que recusa perder.
- Uma chave escrita errada na configuração era ignorada em silêncio, inclusive a que liga a cifra.
  Agora impede o início e diz o nome dela. Pedir replicação a um programa compilado sem ela também.
- `peers` da replicação não funcionava no arquivo de configuração, só por variável de ambiente.
- Consultas ficavam lentas depois de reiniciar uma base grande.
- Arquivos temporários se acumulavam no disco.
- Com vários servidores, um reenvio podia ser gravado duas vezes se o líder mudasse naquele instante.
  Quem decide agora são todos os nós, ao aplicar.
- Em Windows, um segmento podia não fechar se outro programa, como um antivírus, o estivesse lendo.
- Duas limpezas de disco simultâneas podiam terminar em erro.
- Em Windows, a cópia com o banco ligado podia falhar se apanhasse um arquivo a ser substituído.
- Uma queda no meio da troca da chave de assinatura podia dar alarme falso nos auditores.
- A busca por texto ficava várias vezes mais lenta com gravações ao mesmo tempo.
- Um corte de energia logo depois de criar uma base podia levar os primeiros registros, já confirmados, e um corte ao criar ou fechar um segmento podia impedir o servidor de voltar.
- Em cluster, um nó que caísse em certos momentos não voltava sozinho, um nó atrasado podia ficar repetindo a cópia sem terminar, e perder o líder no meio de uma gravação dizia que ela não tinha entrado quando podia ter entrado.
- Em cluster, a cópia que um nó atrasado recebe agora leva um resumo no fim e é conferida antes de ser usada.
- O servidor não parava enquanto alguém estivesse lendo os registros ao vivo.
- O número de arquivos abertos crescia com o tamanho da base.
- A busca por distância entre vetores (`ORDER BY DIST_HYP(...)`) recusava bases com mais de 250 mil registros, e ficou mais rápida.
- `connect(..., root_certificates=...)`, no cliente Python, ligava sem TLS se faltasse `tls=True`.
- Bibliotecas de terceiros com avisos de segurança publicados foram atualizadas, entre elas a que lê
  JSON. As exceções que restam estão explicadas na [política de segurança](../../SECURITY.md).
- O arquivo de citação e o pacote Python embutido indicavam licenças antigas. Todo o projeto é
  GPL-2.0-only.
- A licença ganhou uma [exceção](../../GPL-EXCEPTION.md) que permite ligar e distribuir o programa
  junto com bibliotecas sob a Apache 2.0. O resto da GPL 2.0 não muda.
- Mais de vinte falhas menores de conferência, de limites e de mensagens de erro.

## O que muda ao atualizar

O [guia de migração](MIGRACAO_v4.md) tem a lista completa. O essencial:

- os módulos vêm desligados: quem usa `RECALL`, grafo, segurança ou agentes precisa da edição
  completa e de `modules = [...]`;
- o HTTP só atende a própria máquina, a menos que se diga o contrário;
- a configuração recusa nomes que não conhece;
- os scripts antigos de cópia, serviço e instalação deram lugar aos comandos novos;
- o cliente Python passa à 2.0.0. Os clientes gRPC da 3 continuam funcionando.

É possível voltar para a 3.0.6 ou a 3.1.0 sem converter a base.

## Limitação conhecida

- Só com réplicas: cada envio entre servidores tem 250 ms para chegar. Um registro muito grande em uma
  rede lenta (por exemplo, 4 MB em 100 Mbps) não passa nesse tempo, e o cluster deixa de aceitar
  gravações. Nada confirmado se perde. Use rede rápida entre os servidores ou divida os arquivos
  grandes; a correção fica para a versão 5.

## O que não foi testado

- O instalador do Windows é testado na CI, em um Windows Server; não foi experimentado em outras edições.
- Kubernetes: o chart é validado e desenhado, mas não foi instalado em um cluster.
- O painel foi testado por programa; a aparência não foi conferida em navegadores diferentes.
- `production_mode`, com HSM e autoridade de carimbo reais, segue com
  [pendências](../BLOQUEIOS-PRODUCAO.md).
