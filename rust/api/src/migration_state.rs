use crate::error::VssError;
use async_trait::async_trait;

/// Protocol a committed migration requires its readers and writers to follow.
pub const MIGRATION_PROTOCOL: &str = "bitkit-migration-v1";

/// Longest `store_id` (in characters) a migration state read accepts, matching the
/// `store_id` column of `vss_db`.
pub const MAX_STORE_ID_LENGTH: usize = 120;

/// Request for `getStoreMigrationState`: the migration policy of one store of the
/// authenticated user.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct GetStoreMigrationStateRequest {
	/// The store whose migration policy is read.
	#[prost(string, tag = "1")]
	pub store_id: ::prost::alloc::string::String,
}

/// Archive a committed migration names.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MigrationArchive {
	/// Key of the archive object.
	#[prost(string, tag = "1")]
	pub key: ::prost::alloc::string::String,
	/// SHA-256 of the archive's stored ciphertext. Absent when the migration recorded
	/// that no archive object exists.
	#[prost(bytes = "vec", optional, tag = "2")]
	pub ciphertext_sha256: ::core::option::Option<::prost::alloc::vec::Vec<u8>>,
}

/// An object a committed migration references by key and ciphertext digest.
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct MigrationObject {
	/// Key of the object.
	#[prost(string, tag = "1")]
	pub key: ::prost::alloc::string::String,
	/// SHA-256 of the object's stored ciphertext.
	#[prost(bytes = "vec", tag = "2")]
	pub ciphertext_sha256: ::prost::alloc::vec::Vec<u8>,
}

/// Response for `getStoreMigrationState`.
///
/// A legacy store has `epoch` 0 and every policy field (2 to 7) left empty. A committed
/// migration has `epoch` 1 and `required_protocol` [`MIGRATION_PROTOCOL`].
#[derive(Clone, PartialEq, ::prost::Message)]
pub struct GetStoreMigrationStateResponse {
	/// 0 for a legacy store, 1 for a committed migration.
	#[prost(int64, tag = "1")]
	pub epoch: i64,
	/// Protocol a committed migration requires.
	#[prost(string, tag = "2")]
	pub required_protocol: ::prost::alloc::string::String,
	/// Lowercase UUID of the committed migration.
	#[prost(string, tag = "3")]
	pub migration_id: ::prost::alloc::string::String,
	/// SHA-256 of the committed migration proposal.
	#[prost(bytes = "vec", tag = "4")]
	pub proposal_sha256: ::prost::alloc::vec::Vec<u8>,
	/// The archive the migration names, if any.
	#[prost(message, optional, tag = "5")]
	pub archive: ::core::option::Option<MigrationArchive>,
	/// The encrypted head the migration starts from, if any.
	#[prost(message, optional, tag = "6")]
	pub initial_head: ::core::option::Option<MigrationObject>,
	/// The component objects the migration references, ordered by key.
	#[prost(message, repeated, tag = "7")]
	pub objects: ::prost::alloc::vec::Vec<MigrationObject>,
	/// The authenticated user token the state belongs to.
	#[prost(string, tag = "8")]
	pub effective_principal: ::prost::alloc::string::String,
	/// The store the state belongs to, as requested.
	#[prost(string, tag = "9")]
	pub store_id: ::prost::alloc::string::String,
}

/// Reads the migration policy of a store. Implemented by backends next to [`KvStore`].
///
/// [`KvStore`]: crate::kv_store::KvStore
#[async_trait]
pub trait MigrationStateStore: Send + Sync {
	/// Returns the migration state of `request.store_id` for `user_token`. A store with
	/// no migration record is legacy.
	async fn get_store_migration_state(
		&self, user_token: String, request: GetStoreMigrationStateRequest,
	) -> Result<GetStoreMigrationStateResponse, VssError>;
}

/// Rejects a `store_id` a migration state read can't belong to.
pub fn validate_store_id(store_id: &str) -> Result<(), VssError> {
	if store_id.is_empty()
		|| store_id.chars().count() > MAX_STORE_ID_LENGTH
		|| store_id.contains('\0')
	{
		return Err(VssError::InvalidRequestError(format!(
			"store_id must be 1 to {} characters, with no NUL",
			MAX_STORE_ID_LENGTH
		)));
	}
	Ok(())
}
