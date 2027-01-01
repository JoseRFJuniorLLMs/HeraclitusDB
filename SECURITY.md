# Política de segurança

Relate vulnerabilidades de forma privada pelo recurso **Security Advisories** do
repositório. Não publique dados pessoais, credenciais, amostras de logs de
clientes ou detalhes exploráveis em issues públicas.

O fluxo completo de triagem, severidade, SLA, release emergencial,
divulgação coordenada e regressão está em
[`docs/security/vulnerability-response.md`](docs/security/vulnerability-response.md).

## Gate de dependências

O CI executa `cargo audit --deny warnings` e falha para qualquer achado que não
esteja explicitamente listado abaixo. Uma exceção não significa que o advisory
foi resolvido; significa que o risco foi analisado, limitado e tem condição de
revogação verificável.

| Advisory | Situação em 2026-12-30 | Contenção e condição de revogação |
|---|---|---|
| `RUSTSEC-2026-0235` (`rkyv 0.7.46`) | Presente somente no `Cargo.lock` como feature opcional de `rust_decimal`; não aparece no grafo resolvido nem com `--all-features`. | O CI prova que `cargo tree --workspace --all-features -i rkyv` está vazio. Se entrar no grafo compilado, o build falha e a exceção deixa de ser válida. |
| `RUSTSEC-2025-0141` (`bincode 2.0.1`, não mantido) | Sem vulnerabilidade conhecida, mas é formato legado de segmentos, checkpoints e mensagens internas. | Todos os comprimentos externos são limitados e os registros têm verificação de integridade. A remoção exige uma nova versão de formato com leitura retrocompatível; nenhuma entrada nova de rede deve adotar bincode. |
| `RUSTSEC-2024-0436` (`paste 1.0.15`, não mantido) | Macro transitiva de Arrow/Parquet, usada em compilação. | Acompanhar a remoção pelo upstream. Se surgir vulnerabilidade executável ou alternativa compatível, atualizar imediatamente. |
| `RUSTSEC-2023-0071` (`rsa 0.9.10`, temporização na chave privada) | Sem versão corrigida. O produto só verifica assinaturas RSA, com a chave pública. | O CI prova que nenhuma API de chave privada RSA sai do módulo de teste. Rever quando houver versão corrigida. |
| `RUSTSEC-2026-0387` (`crypto-bigint 0.5.5`, temporização) | Só chega pelo `p256`, usado para verificar. As chaves privadas P-256 existem apenas nos assinadores de desenvolvimento e nos testes. | O CI prova as duas coisas, e falha quando a versão sair do grafo. Resolve-se com a migração para `p256 0.14`. |
| `RUSTSEC-2026-0543` (`chrono 0.4.45`), `RUSTSEC-2026-0555` (`chrono-tz 0.10.4`) e `RUSTSEC-2026-0542` (`humantime 2.4.0`), não mantidos | Sem vulnerabilidade conhecida. Nenhum entra na edição de núcleo: chegam pelo `openraft`, pelo Arrow, pelo DataFusion e pelo `object_store`. | Acompanhar a troca nesses projetos. Se surgir uma vulnerabilidade, a exceção deixa de valer. |

O SDK Python é auditado separadamente com `pip-audit --strict`. A revisão destas
aceitações é obrigatória antes de cada release e, no máximo, a cada 30 dias.
