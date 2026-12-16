//! Native Inventory parsers (StationXML, SC3ML, Dataless SEED) and `rkyv` mmap cache.

#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod config;
mod error;
mod model;
pub mod parsers;
mod response;
mod store;

pub use config::{InventoryConfig, InventorySourceConfig, ReadMode, SqlInventoryQuery};
pub use error::InventoryError;
pub use model::{
    ArchivedChannel, ArchivedInventorySnapshot, ArchivedNetwork, ArchivedStation, Channel,
    ChannelView, INVENTORY_SCHEMA_VERSION, InventorySnapshot, Network, NetworkView, Station,
    StationView,
};
pub use parsers::{
    InventoryFormat, detect_format, parse_inventory_bytes, parse_inventory_file,
    parse_response_inventory_bytes, parse_response_inventory_file,
};
pub use response::{
    ArchivedChannelResponse, ArchivedCommentEntry, ArchivedComplexNumber, ArchivedDecimationStage,
    ArchivedEquipmentEntry, ArchivedInstrumentPolynomial, ArchivedInstrumentSensitivity,
    ArchivedOperatorEntry, ArchivedResponseChannel, ArchivedResponseFilter,
    ArchivedResponseInventorySnapshot, ArchivedResponseListElement, ArchivedResponseNetwork,
    ArchivedResponseStage, ArchivedResponseStation, ArchivedRestrictedStatus, ChannelResponse,
    CommentEntry, ComplexNumber, DecimationStage, DirectResponseInventory, EquipmentEntry,
    InstrumentPolynomial, InstrumentSensitivity, MmapResponseInventory, OperatorEntry,
    RESPONSE_CACHE_FILE_NAME, RESPONSE_INVENTORY_SCHEMA_VERSION, ResponseChannel, ResponseFilter,
    ResponseInventoryReader, ResponseInventorySnapshot, ResponseListElement, ResponseNetwork,
    ResponsePoolBuilder, ResponseStage, ResponseStation, ResponseSyncReport, RestrictedStatus,
    sync_response_inventory,
};
pub use store::{
    DirectInventory, InventoryReader, MmapInventory, SyncReport, stations_to_json_pretty,
    sync_inventory, sync_inventory_with_responses,
};
