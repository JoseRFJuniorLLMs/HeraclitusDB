//! Ficheiros em partes, por gRPC. O HTTP chama as mesmas funções.

use super::*;
use crate::engine::partes::{Aberto, Conclusao, FICHEIRO_KIND};

/// O que vai em cada mensagem de uma leitura. Muitos clientes gRPC só aceitam
/// mensagens até 4 MiB.
const PEDACO: usize = 1 << 20;

impl Service {
    pub(super) async fn guardar_parte(
        &self,
        req: Request<pb::PutPartRequest>,
    ) -> Result<Response<pb::PutPartResponse>, Status> {
        let quem = crate::auth::require(&req, AccessRole::Writer)?;
        let r = req.into_inner();
        let engine = self.engine.clone();
        let g = tokio::task::spawn_blocking(move || {
            engine.gravar_parte(&quem, &r.upload_id, &r.agent_id, r.number, r.data)
        })
        .await
        .map_err(internal)?
        .map_err(status_do_append)?;
        Ok(Response::new(pb::PutPartResponse {
            lsn: g.lsn,
            deduplicated: g.repetido,
        }))
    }

    pub(super) async fn listar_partes(
        &self,
        req: Request<pb::ListPartsRequest>,
    ) -> Result<Response<pb::ListPartsResponse>, Status> {
        let quem = crate::auth::require(&req, AccessRole::Writer)?;
        let numbers = self
            .engine
            .partes_gravadas(&quem, &req.get_ref().upload_id)
            .map_err(status_do_append)?;
        Ok(Response::new(pb::ListPartsResponse { numbers }))
    }

    pub(super) async fn concluir(
        &self,
        req: Request<pb::CompleteFileRequest>,
    ) -> Result<Response<pb::AppendResponse>, Status> {
        let quem = crate::auth::require(&req, AccessRole::Writer)?;
        let r = req.into_inner();
        let mut registo = r
            .record
            .ok_or_else(|| Status::invalid_argument("falta o registo do ficheiro"))?;
        limitar("name", r.name.len(), 1024)?;
        limitar("media_type", r.media_type.len(), 256)?;
        if registo.kind.is_empty() {
            registo.kind = FICHEIRO_KIND.into();
        }
        let comprovante = registo.receipt;
        let c = Conclusao {
            registo: self.episodio_do_pedido(registo, &quem.name)?,
            envio: r.upload_id,
            partes: r.parts,
            tamanho: r.size,
            sha256: r.sha256,
            nome: r.name,
            tipo: r.media_type,
        };
        let engine = self.engine.clone();
        tokio::task::spawn_blocking(move || {
            let g = engine
                .concluir_ficheiro(&quem, c)
                .map_err(status_do_append)?;
            let receipt = if comprovante {
                engine.evidencia(&[g.lsn]).map_err(sem_comprovante(g.lsn))?
            } else {
                String::new()
            };
            Ok(Response::new(pb::AppendResponse {
                lsn: g.lsn,
                deduplicated: g.repetido,
                event_id: g.id,
                receipt,
            }))
        })
        .await
        .map_err(internal)?
    }

    /// Abre o ficheiro e regista que `quem` o leu, antes de sair um byte.
    pub(crate) async fn abrir_ficheiro(
        &self,
        quem: crate::auth::Principal,
        lsn: u64,
    ) -> Result<Aberto, Status> {
        let engine = self.engine.clone();
        tokio::task::spawn_blocking(move || {
            let f = engine.ficheiro(&quem, lsn).map_err(status_do_append)?;
            // Com o titular, para aparecer a quem perguntar quem viu os dados dele.
            let titular = f.as_ref().map_or("", |f| f.agente());
            let texto = format!("ReadFile lsn={lsn} agent_id={titular}");
            engine
                .audit_query(&texto, f.is_some(), &quem.name)
                .map_err(|e| Status::unavailable(e.to_string()))?;
            f.ok_or_else(|| Status::not_found(format!("não há nenhum ficheiro no LSN {lsn}")))
        })
        .await
        .map_err(internal)?
    }

    /// Os bytes `[de, ate)` do ficheiro, aos pedaços.
    pub(crate) fn servir_ficheiro(
        &self,
        f: Aberto,
        de: u64,
        ate: u64,
    ) -> ReceiverStream<Result<Vec<u8>, Status>> {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let engine = self.engine.clone();
        // Numa só tarefa bloqueante: quem lê devagar segura-a no canal, e uma parte
        // de cada vez é o que fica em memória.
        tokio::task::spawn_blocking(move || {
            let (primeira, mut saltar) = f.onde(de);
            let mut resta = ate.saturating_sub(de);
            for i in primeira..f.ficheiro.parts.len() {
                if resta == 0 {
                    return;
                }
                let dados = match engine.ler_parte(&f, i) {
                    Ok(d) => d,
                    Err(e) => {
                        let _ = tx.blocking_send(Err(status_do_append(e)));
                        return;
                    }
                };
                let uteis = &dados[saltar..];
                let uteis = &uteis[..uteis
                    .len()
                    .min(usize::try_from(resta).unwrap_or(usize::MAX))];
                saltar = 0;
                resta -= uteis.len() as u64;
                for p in uteis.chunks(PEDACO) {
                    if tx.blocking_send(Ok(p.to_vec())).is_err() {
                        return;
                    }
                }
            }
        });
        ReceiverStream::new(rx)
    }

    pub(super) async fn ler_ficheiro(
        &self,
        req: Request<pb::ReadFileRequest>,
    ) -> Result<Response<ReceiverStream<Result<pb::FileChunk, Status>>>, Status> {
        let quem = crate::auth::require(&req, AccessRole::Reader)?;
        let r = req.into_inner();
        let f = self.abrir_ficheiro(quem, r.lsn).await?;
        let tamanho = f.ficheiro.size;
        if r.offset > tamanho {
            return Err(Status::out_of_range(format!(
                "o ficheiro tem {tamanho} bytes"
            )));
        }
        let ate = match r.length {
            0 => tamanho,
            n => r.offset.saturating_add(n).min(tamanho),
        };
        let info = pb::FileInfo {
            name: f.ficheiro.name.clone(),
            media_type: f.ficheiro.media_type.clone(),
            size: tamanho,
            sha256: f.ficheiro.sha256.clone(),
        };
        let mut dados = self.servir_ficheiro(f, r.offset, ate).into_inner();
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tokio::spawn(async move {
            let primeira = pb::FileChunk {
                data: Vec::new(),
                info: Some(info),
            };
            let mut seguinte = Some(Ok(primeira));
            while let Some(m) = seguinte {
                if tx.send(m).await.is_err() {
                    return;
                }
                let pedaco = |data| pb::FileChunk { data, info: None };
                seguinte = dados.recv().await.map(|r| r.map(pedaco));
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }
}
