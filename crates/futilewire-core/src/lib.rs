//! Headless pure-Rust offline packet indexing, reassembly, and filtering core.

pub mod error;
pub mod filter;
pub mod model;
pub mod protocols;
pub mod reader;
pub mod reassembly;

pub use error::{CoreError, FilterError};
pub use filter::filter_packets;
pub use model::{
    CaptureFormat, CaptureIndex, CaptureStats, DecryptionSecret, IndexProgress, NO_STREAM,
    PacketDetail, PacketLayer, PacketMeta, PacketRecord, ReassemblyConfig, StreamPayload,
    StreamSegment, StreamSummary, TransportProto, proto,
};
pub use protocols::{ParsedPacket, parse_packet};
pub use reader::index_capture;
pub use reassembly::{
    FragmentKey, FragmentOutcome, IpFragmentReassembler, TcpStreamAssembler,
};
