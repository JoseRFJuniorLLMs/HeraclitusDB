//! Ficheiros grandes: enviam-se em partes e lêem-se aos pedaços.

use crate::{resultado, AppendOptions, AppendResult, Client};
use heraclitus_proto::v1 as pb;
use sha2::{Digest, Sha256};
use std::io::{Error, Read};

/// O tamanho de cada parte.
pub const PART_SIZE: usize = 4 << 20;

#[derive(Debug, Clone, Default)]
pub struct FileOptions {
    /// O nome do envio. Com o mesmo, um envio interrompido continua onde ia.
    pub upload_id: String,
    pub name: String,
    pub media_type: String,
    /// O resto do registo. `idempotency_key` não se usa: é o próprio envio.
    pub record: AppendOptions,
}

/// A leitura de um ficheiro.
pub struct FileReader {
    pub info: pb::FileInfo,
    dados: tonic::Streaming<pb::FileChunk>,
}

impl FileReader {
    /// Os bytes seguintes, ou `None` no fim.
    pub async fn chunk(&mut self) -> Result<Option<Vec<u8>>, tonic::Status> {
        Ok(self.dados.message().await?.map(|c| c.data))
    }
}

fn local(e: Error) -> tonic::Status {
    tonic::Status::aborted(format!("a ler o ficheiro a enviar: {e}"))
}

/// Enche `parte` até ao tamanho dela ou ao fim do ficheiro.
fn encher(de: &mut impl Read, parte: &mut Vec<u8>) -> Result<(), Error> {
    parte.clear();
    de.take(PART_SIZE as u64).read_to_end(parte).map(|_| ())
}

impl Client {
    /// Envia o que `de` der até ao fim e grava o registo do ficheiro.
    ///
    /// Repetir a chamada com o mesmo `upload_id` e o mesmo conteúdo salta o que já
    /// chegou, e se já tinha acabado devolve o registo que lá está.
    pub async fn put_file(
        &mut self,
        agent_id: &str,
        mut de: impl Read,
        opcoes: FileOptions,
    ) -> Result<AppendResult, tonic::Status> {
        let upload_id = opcoes.upload_id;
        let pedido = pb::ListPartsRequest {
            upload_id: upload_id.clone(),
        };
        let gravadas = self
            .pedir(pedido, |mut c, p| async move { c.list_parts(p).await })
            .await?
            .numbers;
        let (mut resumo, mut size, mut number) = (Sha256::new(), 0u64, 0u32);
        let mut parte = Vec::with_capacity(PART_SIZE);
        loop {
            encher(&mut de, &mut parte).map_err(local)?;
            if parte.is_empty() {
                break;
            }
            number += 1;
            size += parte.len() as u64;
            resumo.update(&parte);
            if gravadas.binary_search(&number).is_ok() {
                continue;
            }
            let pedido = pb::PutPartRequest {
                upload_id: upload_id.clone(),
                agent_id: agent_id.into(),
                number,
                data: parte.clone(),
            };
            self.pedir(pedido, |mut c, p| async move { c.put_part(p).await })
                .await?;
        }
        let sha256 = resumo
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let pedido = pb::CompleteFileRequest {
            upload_id,
            record: Some(opcoes.record.pedido(agent_id, &[])),
            parts: number,
            size,
            sha256,
            name: opcoes.name,
            media_type: opcoes.media_type,
        };
        // Concluir relê o ficheiro inteiro no servidor: mais um minuto por GB.
        let prazo = self.request_timeout + std::time::Duration::from_secs(60 * (size >> 30));
        let mut c = self.clone().with_request_timeout(prazo);
        let r = c
            .pedir(pedido, |mut c, p| async move { c.complete_file(p).await })
            .await?;
        Ok(resultado(r))
    }

    /// Lê o ficheiro do registo `lsn`, a partir de `offset`. `length` 0 é até ao fim.
    pub async fn read_file(
        &mut self,
        lsn: u64,
        offset: u64,
        length: u64,
    ) -> Result<FileReader, tonic::Status> {
        // Sem prazo, como o `subscribe`: demora o que o ficheiro demorar.
        let mut pedido = tonic::Request::new(pb::ReadFileRequest {
            lsn,
            offset,
            length,
        });
        self.authorize(&mut pedido);
        let mut dados = self.inner.read_file(pedido).await?.into_inner();
        let info = dados.message().await?.and_then(|c| c.info);
        Ok(FileReader {
            info: info.ok_or_else(|| tonic::Status::internal("a leitura não trouxe o ficheiro"))?,
            dados,
        })
    }
}
