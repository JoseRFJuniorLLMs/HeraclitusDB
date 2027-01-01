//! heraclitus-core — shared types, IDs, errors and config.
//!
//! Design thesis #1: the log is the truth. Everything in this crate exists to
//! describe what goes *into* the log (`Episode`), what is *derived* from it
//! (`Fact`), and how the rest of the system is configured.

pub mod artifact_registry;
pub mod canonical;
pub mod capability;
pub mod condicao;
pub mod config;
pub mod consistency;
pub mod contracts;
pub mod cost;
pub mod data;
pub mod dispatcher;
pub mod ebr;
pub mod error;
pub mod event;
pub mod ficheiros;
pub mod flight;
pub mod format_version;
pub mod hlc;
pub mod id;
pub mod ir;
pub mod memoria;
pub mod mundo;
pub mod numa;
pub mod partes;
pub mod rede;
pub mod retencao;
pub mod runtime;
pub mod sandbox;
pub mod streaming;
pub mod telemetry;
pub mod vm;

pub use canonical::CanonicalKeyCodec;
pub use capability::CapabilityCatalog;
pub use config::{
    AccessCredential, AccessRole, AccessScope, CursorPolicy, FsyncPolicy, HeraclitusConfig,
    IndexMemoryPolicy, Module, RaftTransport, ReplicationConfig, SentinelConfig, SentinelL1Config,
    SentinelL2Config, SentinelL3Config, SentinelMode, SentinelRecoveryConfig, SentinelThreatConfig,
    StorageFormat,
};
pub use consistency::IsolationLevel;
pub use error::HeraclitusError;
pub use event::{Episode, EventKind, Fact, ProductPoint};
pub use hlc::Hlc;
pub use id::{EventId, FactId, Lsn, SegmentId};
pub use runtime::{
    ArtifactType, DatabaseManifest, DerivedExecutionArtifact, ExecutionContext, QueryFingerprint,
    SegmentState, StorageEngine,
};
// SPEC-0050 §70–§72 — vocabulário do catálogo v2. Vive em `runtime` porque é
// contrato partilhado (manifesto, packer, tier, CLI) e não implementação.
pub use runtime::{
    CompressionCodec, DerivedArtifactRef, GenerationState, PhysicalGeneration, PhysicalLayout,
    RetentionPolicy, SegmentDescriptorV2, DEFAULT_GC_GRACE_SECONDS,
};
pub use streaming::{NotificationEvent, StreamSubscriber};
