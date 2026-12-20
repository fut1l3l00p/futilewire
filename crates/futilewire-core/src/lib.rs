//! Headless pure-Rust offline packet indexing, reassembly, and filtering core.

pub mod error;
pub mod extract;
pub mod filter;
pub mod http;
pub mod model;
pub mod protocols;
pub mod reader;
pub mod reassembly;
pub mod search;

pub use error::{CoreError, FilterError};
pub use extract::{
    ArtifactRisk, ArtifactSource, ExtractedArtifact, carve_polyglot_children,
    carve_polyglot_children_with_base_id, default_quarantine_dir, export_artifact,
    extract_artifacts, is_dangerous_extension, shannon_entropy, write_quarantined_artifact,
};
pub use filter::filter_packets;
pub use http::{
    HttpPathNode, HttpTransaction, MultipartFile, build_http_path_tree, decode_chunked,
    decompress_body, extract_http_transactions, extract_http_transactions_budgeted,
};
pub use model::{
    CaptureFormat, CaptureIndex, CaptureStats, DecryptionSecret, IndexProgress, NO_STREAM,
    PacketDetail, PacketLayer, PacketMeta, PacketRecord, ReassemblyConfig, StreamPayload,
    StreamSegment, StreamSummary, TransportProto, proto,
};
pub use protocols::{ParsedPacket, parse_packet};
pub use reader::index_capture;
pub use reassembly::{FragmentKey, FragmentOutcome, IpFragmentReassembler, TcpStreamAssembler};
pub use search::{
    ClueHit, ClueKind, find_default_clues, find_default_clues_cancellable, search_clues,
    search_clues_cancellable, search_clues_decoded, search_clues_decoded_cancellable,
};

#[cfg(test)]
mod tests;
