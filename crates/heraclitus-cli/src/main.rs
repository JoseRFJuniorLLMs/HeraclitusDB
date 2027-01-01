use clap::{Parser, Subcommand};
use heraclitus_cli::servidor;
use heraclitus_crypto::assinatura::Guarda;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "heraclitus",
    version,
    about = "HeraclitusDB admin & inspection CLI"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Inspect a log directory: head, segments, merkle roots.
    LogInspect { dir: PathBuf },
    /// Inspect one HRKL v6 segment without opening a database directory.
    Inspect { segment: PathBuf },
    /// Verify a data directory, a log directory (HRKL v6 or legacy) or one
    /// HRKL v6 segment. Read-only for v6. Exits 1 on damage or when there is nothing
    /// to verify, and 3 when everything reads but a log had no usable CURRENT: a
    /// crash does not leave that, someone touched the folder or the disk failed.
    Verify {
        target: PathBuf,
        /// Recompute the canonical root for one HRKL v6 segment.
        #[arg(long)]
        logical: bool,
    },
    /// Produce a canonical inclusion proof for one LSN in a sealed HRKL v6 segment.
    Prove {
        segment: PathBuf,
        #[arg(long)]
        lsn: u64,
    },
    /// Rebuild HRKI sidecars and publish their references in the v6 HRKM.
    RebuildIndex {
        /// HRKL v6 storage root (the directory containing manifests/segments).
        target: PathBuf,
        #[arg(long, default_value_t = 0.01)]
        fpr: f64,
        /// Do not persist an equality filter for agent_id.
        #[arg(long)]
        no_agent_id: bool,
        /// Do not persist an equality filter for session_id.
        #[arg(long)]
        no_session_id: bool,
    },
    /// SPEC-0050 §90-§97 — plan or run the physical generation GC.
    ///
    /// Reclaims superseded generations (typically the RAW left behind by
    /// packing). Never removes the last canonical authority (§91), always
    /// respects the grace period (§93), legal hold (§94) and the verified-copy
    /// policy (§184). Quarantined generations (§127) need `--collect-quarantined`.
    Gc {
        /// HRKL v6 storage root.
        target: PathBuf,
        /// Show the plan and exit without removing anything.
        #[arg(long)]
        dry_run: bool,
        /// How many HRKM generations to keep (§90).
        #[arg(long, default_value_t = 3)]
        keep_manifests: usize,
        /// §127 — also collect quarantined generations. This destroys evidence
        /// of a problem: only pass it deliberately.
        #[arg(long)]
        collect_quarantined: bool,
    },
    /// Show what the end of a damaged log would lose, and continue without it.
    ///
    /// For when the server refuses to start because the open segment is damaged
    /// or shorter than what was confirmed on disk, and there is no backup or
    /// replica to restore it from. Without `--accept-loss` it only reports.
    RecoverTail {
        /// Data directory or HRKL v6 log directory. The server must be stopped.
        target: PathBuf,
        /// Move the damaged bytes to `quarentena/` and cut the log there. Every
        /// record from the reported LSN on is lost and its LSNs are reused.
        #[arg(long)]
        accept_loss: bool,
    },
    /// Rebuild damaged segments of a stopped database from another copy of the same
    /// history. A rebuilt segment is only accepted if it is exactly what was written.
    Repair {
        data_dir: PathBuf,
        /// A backup, or the data directory of another server of the cluster. Can be
        /// repeated. Without it, only what needs no other copy is repaired.
        #[arg(long)]
        from: Vec<PathBuf>,
    },
    /// The isolated databases of a running server.
    Database {
        #[command(flatten)]
        ligacao: servidor::Ligacao,
        #[command(subcommand)]
        command: servidor::Bancos,
    },
    /// Who may enter a running server.
    User {
        #[command(flatten)]
        ligacao: servidor::Ligacao,
        #[command(subcommand)]
        command: servidor::Utilizadores,
    },
    /// How long a running server keeps content.
    Retention {
        #[command(flatten)]
        ligacao: servidor::Ligacao,
        /// The database, when it is not the one of the credential.
        #[arg(long)]
        database: Option<String>,
        #[command(subcommand)]
        command: servidor::Retencao,
    },
    /// Send and download large files.
    File {
        #[command(flatten)]
        ligacao: servidor::Ligacao,
        /// The database, when it is not the one of the credential.
        #[arg(long)]
        database: Option<String>,
        #[command(subcommand)]
        command: servidor::Ficheiros,
    },
    /// Copy, check and restore a data directory, with the server running or not.
    /// Encryption and signing keys never go in the copy: see `backup keys`.
    Backup {
        #[command(subcommand)]
        command: BackupCmd,
    },
    /// The key that signs the state of the database.
    Signing {
        #[command(subcommand)]
        command: SigningCmd,
    },
    /// Storage diagnostics that never repair or mutate the inspected database.
    Storage {
        #[command(subcommand)]
        command: StorageCmd,
    },
    /// Inspect the HRKL v6 internal manifest (HRKM): segments, generations,
    /// background queues and export watermark. Read-only.
    Manifest {
        #[command(subcommand)]
        command: ManifestCmd,
    },
    /// SPEC-0050 §129-§133 — migrate a v1-v5 log directory to a NEW HRKL v6
    /// storage root.
    ///
    /// Never destructive: the source is left byte-for-byte intact, the
    /// destination must not already exist, and every segment leaves a
    /// verifiable receipt pairing the legacy root with the v6 logical root.
    /// Delete the legacy data yourself, after checking the receipts.
    MigrateV6 {
        /// Legacy log directory (the one holding the `.hrkl` files).
        source: PathBuf,
        /// New HRKL v6 storage root; must not exist or must be empty.
        destination: PathBuf,
        /// Skip the per-segment record-by-record equivalence check.
        ///
        /// Faster, and a worse trade than it looks: migration recomputes the
        /// canonical identity from scratch, so a codec bug would produce a
        /// plausible-but-wrong v6 segment that only surfaces when someone
        /// tries to prove an LSN months later.
        #[arg(long)]
        no_verify: bool,
    },
    /// SPEC-0050 Fase 6 — publish the lakehouse projection (Parquet + Iceberg
    /// + Delta) for every sealed segment the HRKM has not exported yet.
    ///
    /// Writes: it materialises objects at the destination and commits a new
    /// HRKM generation. Running it twice is a no-op — the queue lives in the
    /// manifest, so idempotency does not depend on this process remembering
    /// anything.
    #[cfg(feature = "lakehouse")]
    Export {
        /// HRKL v6 storage root (the directory containing manifests/segments).
        target: PathBuf,
        /// Destination: a local directory or an object store URL.
        #[arg(long)]
        to: String,
        /// Table name published in the Iceberg/Delta catalogues.
        #[arg(long, default_value = "episodios")]
        table: String,
    },
    /// Reescreve um data-dir inteiro num destino NOVO com cifra por agent_id.
    /// Preserva LSN, EventId e HLC; nunca altera nem apaga a origem.
    MigrateEncrypt {
        /// Data-dir de origem (contém `log/` e, opcionalmente, `keys/`).
        source: PathBuf,
        /// Data-dir novo; deve não existir.
        destination: PathBuf,
    },
    /// Gera credenciais RBAC bootstrap sem imprimir tokens no terminal.
    InitCredentials {
        /// Diretório novo que receberá credentials.json e tokens separados.
        output: PathBuf,
    },
    /// QPS x recall@10 harness on a synthetic hierarchical dataset (M7).
    #[cfg(feature = "bench")]
    Bench {
        #[arg(long, default_value_t = 20_000)]
        n: usize,
        #[arg(long, default_value_t = 16)]
        dim: usize,
        #[arg(long, default_value_t = 100)]
        queries: usize,
    },
    /// Anchor the sealed state as development evidence (not ICP-Brasil validated).
    Anchor {
        /// Data directory or log directory.
        dir: PathBuf,
        /// Where to write the receipt (default: next to the log directory).
        #[arg(long)]
        receipts: Option<PathBuf>,
        /// Endpoint RFC 3161 externo. Um URL `https://` usa o cliente que
        /// valida a cadeia e exige `--trust-store`; `http://` continua a ser
        /// transporte em claro sem validacao nenhuma.
        #[arg(long)]
        tsa_url: Option<String>,
        /// Pasta com as ancoras de confianca do orgao (SPEC-0046 §11).
        /// Obrigatoria quando `--tsa-url` e https://.
        #[arg(long)]
        trust_store: Option<PathBuf>,
        /// Pasta com as CRLs das ACs. Só se aplica a `https://` e exige
        /// `--trust-store`.
        #[arg(long)]
        crl_dir: Option<PathBuf>,
        /// OID RFC 3161 exigido no pedido e na resposta da ACT.
        #[arg(long)]
        policy_oid: Option<String>,
        /// Authority/policy name recorded in the receipt.
        #[arg(long, default_value = "ACT-dev")]
        policy: String,
    },
    /// Lista as ancoras instaladas com as impressoes digitais, para as conferir
    /// com as publicadas pelo ITI fora de banda (SPEC-0046 §11).
    TrustStore {
        /// Pasta com as ancoras (PEM/DER).
        dir: PathBuf,
    },
    /// Verifica um `.tst` avulso emitido por uma ACT contra as ancoras
    /// instaladas. E o caminho para provar interoperabilidade sem por o
    /// sistema a ancorar em producao.
    VerifyToken {
        /// Arquivo com o TimeStampToken em DER.
        token: PathBuf,
        /// Pasta com as ancoras de confianca do orgao.
        #[arg(long)]
        trust_store: PathBuf,
        /// Pasta com as CRLs. Sem ela a revogacao NAO e consultada.
        #[arg(long)]
        crl_dir: Option<PathBuf>,
        /// O SHA-256 (hex) do que se espera ter sido carimbado. Sem ele, o
        /// carimbo NAO e ligado a nenhum conteudo e o relatorio di-lo.
        #[arg(long)]
        imprint: Option<String>,
        /// OID da política que o `TSTInfo` tem obrigatoriamente de declarar.
        #[arg(long)]
        policy_oid: Option<String>,
    },
    /// Re-verify receipts: commitment integrity plus available token validation.
    VerifyReceipts {
        /// Pasta com as âncoras de confiança (PEM/DER) do órgão. Sem ela a
        /// cadeia dos tokens externos NÃO é validada e o resultado é
        /// inconclusivo por construção (SPEC-0046 §11).
        #[arg(long)]
        trust_store: Option<PathBuf>,
        /// Pasta com as CRLs das ACs. Exige `--trust-store`. Sem ela a
        /// revogação NÃO é consultada e o relatório di-lo (SPEC-0046 §9).
        #[arg(long)]
        crl_dir: Option<PathBuf>,
        /// Data directory or log directory.
        dir: PathBuf,
        /// Receipts directory (default: next to the log directory).
        #[arg(long)]
        receipts: Option<PathBuf>,
        /// OID da política que todos os tokens externos têm de declarar.
        #[arg(long)]
        policy_oid: Option<String>,
    },
    /// SPEC-0074/0075/0076 — Heraclitus Agent Black Box: evidência de agentes,
    /// pacotes periciais e verificação offline.
    ///
    /// `heraclitus agent verify` é o comando que uma perícia corre sobre um
    /// Evidence Bundle: sem rede, sem base de dados, sem servidor.
    #[cfg(feature = "agent")]
    Agent {
        #[command(subcommand)]
        command: AgentCmd,
    },
    /// Monitor HeraclitusDB in real-time (inserts/sec, memory, disk, services) with RedHat/Fedora style badges.
    Top {
        /// REST API endpoint URL.
        #[arg(long, default_value = "http://127.0.0.1:7475")]
        url: String,
        /// Username for Basic Auth.
        #[arg(long, default_value = "admin")]
        user: String,
        /// Password for Basic Auth. Prefer --pass-file: the command line is
        /// visible to the other users of the machine.
        #[arg(long)]
        pass: Option<String>,
        /// Read the Basic Auth password from this file instead of --pass
        /// (keeps it out of the process list).
        #[arg(long, conflicts_with = "pass")]
        pass_file: Option<PathBuf>,
        /// Refresh interval in seconds.
        #[arg(long, default_value_t = 1.0)]
        interval: f64,
        /// CI report with the formal-proof status (schema
        /// heraclitus.proof-status.v1). Without it no proof shows as PROVED.
        #[arg(long)]
        proof_status: Option<PathBuf>,
    },
}

#[cfg(feature = "agent")]
#[derive(Subcommand)]
enum AgentCmd {
    /// Verifica um Evidence Bundle offline (SPEC-0074 §18).
    ///
    /// Códigos de saída: 0 VERIFIED, 2 INVALID_BUNDLE, 3 DIGEST_MISMATCH,
    /// 4 PROOF_FAILURE, 5 UNSUPPORTED_VERSION, 6 INCOMPLETE_SELECTION,
    /// 7 ATTESTATION_FAILURE.
    Verify {
        /// O arquivo `.zip` do bundle.
        bundle: PathBuf,
        /// Saída para automação.
        #[arg(long)]
        json: bool,
        /// Raiz lógica (hex) obtida fora do pacote, por exemplo de `admin
        /// seal` ou de `heraclitus verify` sobre a base. Repetível. Se alguma
        /// raiz do pacote não estiver na lista, o resultado é PROOF_FAILURE.
        #[arg(long = "expected-root")]
        expected_roots: Vec<String>,
    },
    /// Mostra o conteúdo de um bundle sem o verificar.
    Inspect { bundle: PathBuf },
    /// Exporta um Evidence Bundle a partir de um directório de dados.
    ///
    /// Abre o log directamente, e por isso é recusado enquanto um servidor o
    /// tiver aberto. Numa base cifrada precisa da pasta `keys`, ao lado da do
    /// log. Com o servidor de pé, use
    /// `POST /api/v1/agent/evidence/export`, que exporta pelo processo que já
    /// tem o log aberto.
    Export {
        /// Directório de dados (ou o directório do log).
        data_dir: PathBuf,
        /// Arquivo `.zip` de destino.
        #[arg(long)]
        to: PathBuf,
        /// Exportar só este run.
        #[arg(long)]
        run: Option<String>,
        /// Janela de tempo, em nanos Unix.
        #[arg(long)]
        from: Option<u64>,
        #[arg(long = "until")]
        until: Option<u64>,
        #[arg(long, default_value = "default")]
        tenant: String,
    },
    /// Cria um run de demonstração completo, sem chave de API nem rede.
    ///
    /// ESCREVE no directório indicado. Não aponte para o directório de um
    /// servidor A CORRER: o HRKL não tem trinco entre processos. Para ver o
    /// demo com o servidor de pé, use antes o agente de exemplo
    /// (`examples/agent-black-box/sample-python-agent/sample.py`), que fala
    /// OTLP em vez de abrir o log.
    Demo {
        #[arg(default_value = "./data")]
        data_dir: PathBuf,
        /// URL da Consola, só para imprimir a ligação.
        #[arg(long, default_value = "http://localhost:8080")]
        console: String,
    },
    /// Diagnóstico orientado a acção (SPEC-0076 §23).
    Doctor {
        #[arg(default_value = "./data")]
        data_dir: PathBuf,
        /// Arquivo TOML com `[agent_black_box]` e `[agent_gateway]`.
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Valida e simula documentos de policy (SPEC-0075 §22–§23).
    Policy {
        #[command(subcommand)]
        command: PolicyCmd,
    },
}

#[cfg(feature = "agent")]
#[derive(Subcommand)]
enum PolicyCmd {
    /// Lê e valida um documento `agent-policy-v1`, sem activar nada.
    Validate { file: PathBuf },
    /// Reavalia o histórico já registrado com uma policy candidata.
    Simulate {
        file: PathBuf,
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        /// A policy activa contra a qual comparar. Sem ela, compara contra o
        /// default do produto (negar tudo).
        #[arg(long)]
        active: Option<PathBuf>,
        #[arg(long)]
        from: Option<u64>,
        #[arg(long = "until")]
        until: Option<u64>,
    },
}

#[derive(Subcommand)]
enum BackupCmd {
    /// Copy the data directory to a new folder under `--to`.
    Create {
        data_dir: PathBuf,
        #[arg(long)]
        to: PathBuf,
        /// Share unchanged files with the newest copy in `--to` through hard
        /// links. Each copy is still complete: deleting the older one is safe.
        #[arg(long)]
        incremental: bool,
    },
    /// Copy the encryption and signing keys to a folder of their own. Whoever
    /// has it reads the encrypted content and signs as the database.
    Keys {
        data_dir: PathBuf,
        #[arg(long)]
        to: PathBuf,
    },
    /// Check every file against the manifest and verify the copied log.
    Verify { backup: PathBuf },
    /// Restore into a directory that does not exist yet.
    Restore {
        backup: PathBuf,
        #[arg(long)]
        to: PathBuf,
        /// Also restore the keys from this `backup keys` folder.
        #[arg(long)]
        keys: Option<PathBuf>,
        /// A newer `keys` folder: subjects erased there stay erased here.
        #[arg(long, requires = "keys")]
        erasures_from: Vec<PathBuf>,
        /// Accept that subjects erased after the copy become readable again.
        #[arg(long, requires = "keys")]
        accept_older_keys: bool,
        /// A signed state someone kept: refuse a copy that does not contain it.
        #[arg(long, requires = "key")]
        state: Option<PathBuf>,
        /// The database public key, or @file.
        #[arg(long)]
        key: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum KeyPlace {
    File,
    Hsm,
}

#[derive(Subcommand)]
enum SigningCmd {
    /// Print the public key, to hand to auditors and clients by another channel.
    Show {
        data_dir: PathBuf,
        /// Where the key is, when `signing_dir` is configured.
        #[arg(long)]
        signing_dir: Option<PathBuf>,
    },
    /// Replace the key, with the server stopped. The change is signed by both
    /// keys, so whoever trusts the old one follows it to the new one.
    ///
    /// Also moves the key to an HSM, or out of it: say where with `--to`.
    Rotate {
        data_dir: PathBuf,
        #[arg(long)]
        signing_dir: Option<PathBuf>,
        /// Where to create the new key. Without it, where the current one is.
        #[arg(long, value_enum)]
        to: Option<KeyPlace>,
        /// PKCS#11 library of the HSM. Needed if the current key or the new one is
        /// there.
        #[arg(long, requires_all = ["hsm_token", "hsm_pin_file"])]
        hsm_module: Option<PathBuf>,
        /// Token label, or serial number.
        #[arg(long, requires = "hsm_module")]
        hsm_token: Option<String>,
        /// File with the PIN.
        #[arg(long, requires = "hsm_module")]
        hsm_pin_file: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum StorageCmd {
    /// Compare HRKM, physical generations and HRKI sidecars read-only.
    Doctor { dir: PathBuf },
}

#[derive(Subcommand)]
enum ManifestCmd {
    /// Render the current HRKM: segments, generations, queues, watermarks.
    Show { dir: PathBuf },
}

/// Encaminha `heraclitus agent ...` e devolve `(saída, código de saída)`.
#[cfg(feature = "agent")]
fn run_agent(command: AgentCmd) -> Result<(String, i32), String> {
    use heraclitus_cli::agent;
    Ok(match command {
        AgentCmd::Verify {
            bundle,
            json,
            expected_roots,
        } => agent::verify(&bundle, json, expected_roots),
        AgentCmd::Inspect { bundle } => (agent::inspect(&bundle)?, 0),
        AgentCmd::Export {
            data_dir,
            to,
            run,
            from,
            until,
            tenant,
        } => (agent::export(&data_dir, &to, run, from, until, &tenant)?, 0),
        AgentCmd::Demo { data_dir, console } => (agent::run_demo(&data_dir, &console)?, 0),
        AgentCmd::Doctor {
            data_dir,
            config,
            json,
        } => agent::doctor(&data_dir, config.as_deref(), json)?,
        AgentCmd::Policy { command } => match command {
            PolicyCmd::Validate { file } => (agent::policy_validate(&file)?, 0),
            PolicyCmd::Simulate {
                file,
                data_dir,
                active,
                from,
                until,
            } => (
                agent::policy_simulate(&file, &data_dir, active.as_deref(), from, until)?,
                0,
            ),
        },
    })
}

fn receipts_dir_for(dir: &std::path::Path, receipts: Option<PathBuf>) -> PathBuf {
    receipts.unwrap_or_else(|| {
        // Ao lado da raiz do LOG, que é onde o servidor os escreve, também
        // quando o operador indica o directório de dados. Um `dir` sem log é
        // recusado pelo comando logo a seguir, com a mensagem própria.
        let raiz = heraclitus_cli::raiz_do_log(dir)
            .map(|r| r.caminho().to_path_buf())
            .unwrap_or_else(|_| dir.to_path_buf());
        raiz.parent()
            .map(|p| p.join("receipts"))
            .unwrap_or_else(|| PathBuf::from("receipts"))
    })
}

fn main() {
    let cli = Cli::parse();
    // `heraclitus agent` precisa de mais códigos de saída do que 0/1 — os de
    // §18 são contrato para scripts periciais — e por isso sai antes do mapa
    // geral, que colapsa tudo em 1.
    let cmd = match cli.cmd {
        #[cfg(feature = "agent")]
        Cmd::Agent { command } => {
            let (saida, codigo) = run_agent(command).unwrap_or_else(|e| (e, 1));
            if codigo == 0 {
                println!("{saida}");
            } else {
                eprintln!("{saida}");
            }
            std::process::exit(codigo);
        }
        outro => outro,
    };
    // Um aviso não é uma falha nem um sucesso. Não é 2 porque esse já diz que a linha
    // de comando está mal escrita.
    let mut codigo = 0;
    let cli = Cli { cmd };
    // Uma falha de integridade (verify/verify-receipts) ou qualquer erro TEM de
    // devolver código de saída 1 — scripts forenses gateiam com `&&`/`||`.
    let result: Result<String, String> = match cli.cmd {
        Cmd::LogInspect { dir } => heraclitus_cli::log_inspect(&dir).map_err(|e| e.to_string()),
        Cmd::Inspect { segment } => heraclitus_cli::inspect_v6(&segment).map_err(|e| e.to_string()),
        Cmd::Verify { target, logical } => {
            let c = heraclitus_cli::conferir(&target, logical);
            if c.as_ref().is_ok_and(|c| c.sem_current) {
                codigo = 3;
            }
            c.map(|c| c.texto).map_err(|e| e.to_string())
        }
        Cmd::Prove { segment, lsn } => {
            heraclitus_cli::prove_v6_lsn(&segment, lsn).map_err(|e| e.to_string())
        }
        Cmd::Gc {
            target,
            dry_run,
            keep_manifests,
            collect_quarantined,
        } => heraclitus_cli::gc_v6(&target, dry_run, keep_manifests, collect_quarantined)
            .map_err(|e| e.to_string()),
        Cmd::Manifest { command } => match command {
            ManifestCmd::Show { dir } => {
                heraclitus_cli::manifest_show_v6(&dir).map_err(|e| e.to_string())
            }
        },
        Cmd::MigrateV6 {
            source,
            destination,
            no_verify,
        } => {
            heraclitus_cli::migrate_v6(&source, &destination, !no_verify).map_err(|e| e.to_string())
        }
        #[cfg(feature = "lakehouse")]
        Cmd::Export { target, to, table } => {
            heraclitus_cli::export_lakehouse_v6(&target, &to, &table).map_err(|e| e.to_string())
        }
        Cmd::RebuildIndex {
            target,
            fpr,
            no_agent_id,
            no_session_id,
        } => heraclitus_cli::rebuild_index_v6(&target, fpr, !no_agent_id, !no_session_id)
            .map_err(|e| e.to_string()),
        Cmd::Storage {
            command: StorageCmd::Doctor { dir },
        } => heraclitus_cli::storage_doctor_v6(&dir).map_err(|e| e.to_string()),
        Cmd::MigrateEncrypt {
            source,
            destination,
        } => heraclitus_cli::migrate_encrypt(&source, &destination).map_err(|e| e.to_string()),
        Cmd::InitCredentials { output } => {
            heraclitus_cli::init_credentials(&output).map_err(|e| e.to_string())
        }
        #[cfg(feature = "bench")]
        Cmd::Bench { n, dim, queries } => {
            Ok(heraclitus_cli::bench::bench_recall(n, dim, queries).to_markdown())
        }
        Cmd::Anchor {
            dir,
            receipts,
            tsa_url,
            policy,
            trust_store,
            crl_dir,
            policy_oid,
        } => {
            let rdir = receipts_dir_for(&dir, receipts);
            heraclitus_cli::anchor(
                &dir,
                &rdir,
                tsa_url,
                policy,
                trust_store.as_deref(),
                crl_dir.as_deref(),
                policy_oid.as_deref(),
            )
        }
        Cmd::TrustStore { dir } => heraclitus_cli::trust_store_listar(&dir),
        Cmd::VerifyToken {
            token,
            trust_store,
            crl_dir,
            imprint,
            policy_oid,
        } => heraclitus_cli::verify_token(
            &token,
            &trust_store,
            crl_dir.as_deref(),
            imprint.as_deref(),
            policy_oid.as_deref(),
        ),
        Cmd::VerifyReceipts {
            dir,
            receipts,
            trust_store,
            crl_dir,
            policy_oid,
        } => {
            let rdir = receipts_dir_for(&dir, receipts);
            heraclitus_cli::verify_receipts(
                &dir,
                &rdir,
                trust_store.as_deref(),
                crl_dir.as_deref(),
                policy_oid.as_deref(),
            )
        }
        Cmd::RecoverTail {
            target,
            accept_loss,
        } => heraclitus_cli::recuperar_cauda(&target, accept_loss).map_err(|e| e.to_string()),
        Cmd::Signing { command } => match command {
            SigningCmd::Show {
                data_dir,
                signing_dir,
            } => heraclitus_cli::chave_de_estado(&data_dir, signing_dir.as_deref()),
            SigningCmd::Rotate {
                data_dir,
                signing_dir,
                to,
                hsm_module,
                hsm_token,
                hsm_pin_file,
            } => {
                let destino = to.map(|t| match t {
                    KeyPlace::File => Guarda::Ficheiro,
                    KeyPlace::Hsm => Guarda::Cofre,
                });
                let hsm = match (hsm_module, hsm_token, hsm_pin_file) {
                    (Some(m), Some(t), Some(p)) => heraclitus_cli::abrir_hsm(&m, &t, &p).map(Some),
                    _ => Ok(None),
                };
                hsm.and_then(|h| {
                    heraclitus_cli::trocar_chave_de_estado_para(
                        &data_dir,
                        signing_dir.as_deref(),
                        destino,
                        h.as_deref(),
                    )
                })
            }
        },
        Cmd::Repair { data_dir, from } => {
            heraclitus_cli::reparar(&data_dir, &from).map_err(|e| e.to_string())
        }
        Cmd::Database { ligacao, command } => servidor::bancos(&ligacao, command),
        Cmd::User { ligacao, command } => servidor::utilizadores(&ligacao, command),
        Cmd::Retention {
            ligacao,
            database,
            command,
        } => servidor::retencao(&ligacao, database.as_deref(), command),
        Cmd::File {
            ligacao,
            database,
            command,
        } => servidor::ficheiros(&ligacao, database.as_deref(), command),
        Cmd::Backup { command } => match command {
            BackupCmd::Create {
                data_dir,
                to,
                incremental,
            } => heraclitus_cli::backup::criar(&data_dir, &to, incremental),
            BackupCmd::Keys { data_dir, to } => heraclitus_cli::backup::chaves(&data_dir, &to),
            BackupCmd::Verify { backup } => heraclitus_cli::backup::conferir(&backup),
            BackupCmd::Restore {
                backup,
                to,
                keys,
                erasures_from,
                accept_older_keys,
                state,
                key,
            } => heraclitus_cli::backup::restaurar(
                &backup,
                &to,
                &heraclitus_cli::backup::Chaves {
                    copia: keys,
                    apagamentos: erasures_from,
                    aceitar_antigas: accept_older_keys,
                },
                state.as_deref().zip(key.as_deref()),
            ),
        },
        Cmd::Top {
            url,
            user,
            pass,
            pass_file,
            interval,
            proof_status,
        } => {
            let pass = match pass_file {
                Some(path) => heraclitus_cli::top::read_pass_file(&path),
                None => Ok(pass.unwrap_or_default()),
            };
            pass.and_then(|pass| {
                heraclitus_cli::top::run_top(&url, &user, &pass, interval, proof_status.as_deref())
            })
        }
        // Tratado acima, com códigos de saída próprios (§18).
        #[cfg(feature = "agent")]
        Cmd::Agent { .. } => unreachable!("`agent` sai antes deste mapa"),
    };
    match result {
        Ok(out) => println!("{out}"),
        Err(out) => {
            eprintln!("{out}");
            std::process::exit(1);
        }
    }
    std::process::exit(codigo);
}
