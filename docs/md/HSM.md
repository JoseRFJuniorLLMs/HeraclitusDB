# A chave de assinatura em um HSM

O servidor assina o estado do histórico com uma chave Ed25519. Por padrão ela fica em um arquivo, e
quem copiar esse arquivo assina como a base. Com um HSM a chave nasce no equipamento e não sai dele:
o servidor pede assinaturas, e copiar o disco não leva a chave.

É opcional e vem na edição completa.

## O que o equipamento precisa ter

- Um módulo **PKCS#11** do fabricante, instalado no servidor.
- Assinatura **Ed25519** (`CKM_EDDSA`). Muitos modelos antigos só fazem RSA e ECDSA. Nesse caso o
  servidor diz isso e não inicia.
- Um token iniciado, com PIN de usuário.

Foi testado com o SoftHSM, que é um HSM em programa. **Nenhum equipamento real foi testado.** Antes de
usar o seu, rode os testes com o módulo dele, em um token que não sirva para mais nada:

```
HERACLITUS_TEST_PKCS11_MODULE=/caminho/do/modulo.so cargo test -p heraclitus-hsm --test softhsm
```

Eles esperam tokens com as etiquetas e o PIN que estão em `crates/heraclitus-hsm/tests/comum/mod.rs`.

## Uma base nova

```toml
signing_hsm = { module = "/usr/lib/softhsm/libsofthsm2.so", token = "heraclitusdb", pin_file = "/etc/heraclitusdb/hsm.pin" }
```

`token` é a etiqueta ou o número de série. O arquivo do PIN só deve poder ser lido por quem roda o
servidor. No primeiro início, a chave é criada no equipamento, marcada como não exportável.

## Uma base que já tem chave em arquivo

Pare o servidor e troque a chave:

```
heraclitus signing rotate /var/lib/heraclitusdb --to hsm \
    --hsm-module /usr/lib/softhsm/libsofthsm2.so --hsm-token heraclitusdb --hsm-pin-file /etc/heraclitusdb/hsm.pin
```

Depois ponha `signing_hsm` na configuração e inicie. A troca é assinada pelas duas chaves, por isso
auditores e testemunhas seguem sozinhos. A chave antiga é apagada do disco. O caminho inverso é
`--to file`.

Se a configuração pedir o HSM e a base ainda assinar com um arquivo, o servidor não inicia e diz o que
fazer. Ele nunca troca de chave por conta própria.

## Se o HSM ficar fora do ar

- **Gravações e consultas continuam.** Só o que precisa de assinatura falha: comprovante, estado assinado
  e provas novas respondem `unavailable`. O registro fica gravado, e o comprovante se pede depois.
- Quando o equipamento volta, o servidor abre outra sessão sozinho. Alguns módulos de rede não se
  recuperam sem reiniciar o programa que os usa. Teste isso no seu.
- Se o PIN for recusado, o servidor não tenta de novo, para não bloquear o token.
- O servidor não inicia sem o HSM.

## O que isto não resolve

- **Quem manda no servidor enquanto ele roda pode pedir assinaturas.** O HSM impede que a chave seja
  copiada, não que seja usada ali. Para isso existem as [testemunhas](TESTEMUNHAS.md).
- **A cópia da chave é com o fabricante.** `heraclitus backup keys` só copia a referência. Se o
  equipamento se perder sem cópia, será preciso entregar uma chave nova aos auditores por outro canal.
- **A chave que cifra os dados** não fica no HSM.

Cada estado novo pede uma assinatura ao equipamento. Quem pede comprovante em cada gravação fica limitado
pela velocidade dele.
