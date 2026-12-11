use crate::postgres_store::PostgresBackend;

use api::error::VssError;
use api::kv_store::GLOBAL_VERSION_KEY;
use api::migration_state::{
	validate_store_id, GetStoreMigrationStateRequest, GetStoreMigrationStateResponse,
	MigrationArchive, MigrationObject, MigrationStateStore, MIGRATION_PROTOCOL,
};
use async_trait::async_trait;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use tokio_postgres::tls::{MakeTlsConnect, TlsConnect};
use tokio_postgres::Socket;

/// First 8 bytes of the identifier's SHA-256, in hex: enough to find its row, without
/// putting the identifier in logs.
fn log_id(id: &str) -> String {
	Sha256::digest(id.as_bytes())[..8].iter().map(|b| format!("{:02x}", b)).collect()
}

/// Most component objects one migration state may reference.
const MAX_MIGRATION_OBJECTS: usize = 32;
/// Longest object key, in bytes.
const MAX_KEY_BYTES: usize = 600;

// One statement, so the state row and its objects come from the same snapshot.
const GET_MIGRATION_STATE_STMT: &str = "SELECT s.migration_id::text AS migration_id, s.proposal_sha256,
	    s.archive_key, s.archive_ciphertext_sha256, s.initial_head_key, s.initial_head_ciphertext_sha256,
	    COALESCE(array_agg(o.key ORDER BY o.key) FILTER (WHERE o.key IS NOT NULL), '{}') AS object_keys,
	    COALESCE(array_agg(o.ciphertext_sha256 ORDER BY o.key) FILTER (WHERE o.key IS NOT NULL), '{}') AS object_digests
	FROM vss_migration_state s
	LEFT JOIN vss_migration_object o ON o.user_token = s.user_token AND o.store_id = s.store_id
	WHERE s.user_token = $1 AND s.store_id = $2
	GROUP BY s.user_token, s.store_id";

#[async_trait]
impl<T> MigrationStateStore for PostgresBackend<T>
where
	T: MakeTlsConnect<Socket> + Clone + Send + Sync + 'static,
	T::Stream: Send + Sync,
	T::TlsConnect: Send,
	<<T as MakeTlsConnect<Socket>>::TlsConnect as TlsConnect<Socket>>::Future: Send,
{
	async fn get_store_migration_state(
		&self, user_token: String, request: GetStoreMigrationStateRequest,
	) -> Result<GetStoreMigrationStateResponse, VssError> {
		validate_store_id(&request.store_id)?;
		// Readers reject a principal they can't hold; vss_db stores user tokens the same way.
		if user_token.is_empty() || user_token.chars().count() > 120 || user_token.contains('\0') {
			return Err(VssError::AuthError("The user token can't own a store".to_string()));
		}
		let conn = self
			.pool
			.get()
			.await
			.map_err(|e| internal(format!("Failed to fetch a connection from Pool: {}", e)))?;
		let row = conn
			.query_opt(GET_MIGRATION_STATE_STMT, &[&user_token, &request.store_id])
			.await
			.map_err(|e| internal(format!("Database operation failed. {}", e)))?;

		let mut response = GetStoreMigrationStateResponse {
			effective_principal: user_token,
			store_id: request.store_id,
			..Default::default()
		};
		let Some(row) = row else {
			// No migration record: a legacy store, with every policy field left empty.
			return Ok(response);
		};

		let keys: Vec<String> = row.get("object_keys");
		let digests: Vec<Vec<u8>> = row.get("object_digests");
		response.epoch = 1;
		response.required_protocol = MIGRATION_PROTOCOL.to_string();
		response.migration_id = row.get("migration_id");
		response.proposal_sha256 = row.get("proposal_sha256");
		response.archive = row.get::<_, Option<String>>("archive_key").map(|key| {
			MigrationArchive { key, ciphertext_sha256: row.get("archive_ciphertext_sha256") }
		});
		response.initial_head = row.get::<_, Option<String>>("initial_head_key").map(|key| {
			MigrationObject { key, ciphertext_sha256: row.get("initial_head_ciphertext_sha256") }
		});
		response.objects = keys
			.into_iter()
			.zip(digests)
			.map(|(key, ciphertext_sha256)| MigrationObject { key, ciphertext_sha256 })
			.collect();

		// The table checks can't cover every rule readers enforce; never serve a state
		// they would reject.
		if !is_valid_committed_state(&response) {
			// Identifiers are logged hashed. Find the row with
			// `WHERE left(encode(sha256(convert_to(user_token, 'UTF8')), 'hex'), 16) = '<user prefix>'
			// AND left(encode(sha256(convert_to(store_id, 'UTF8')), 'hex'), 16) = '<store prefix>'`.
			eprintln!(
				"Stored migration state of user_token sha256 {} store_id sha256 {} breaks the bitkit-migration-v1 rules",
				log_id(&response.effective_principal),
				log_id(&response.store_id)
			);
			return Err(internal("Stored migration state is invalid".to_string()));
		}
		Ok(response)
	}
}

fn internal(message: String) -> VssError {
	VssError::InternalServerError(message)
}

fn valid_key(key: &str) -> bool {
	!key.is_empty()
		&& key.len() <= MAX_KEY_BYTES
		&& key != GLOBAL_VERSION_KEY
		&& key != "vss_global_version"
}

/// Checks a committed state against what `bitkit-migration-v1` readers accept: identities
/// of at most 120 bytes, 32-byte digests, at most 32 distinct objects, an initial head that
/// is neither the archive nor an object, and an archive that, when it is also an object,
/// has that object's digest.
pub(crate) fn is_valid_committed_state(state: &GetStoreMigrationStateResponse) -> bool {
	if state.store_id.len() > 120
		|| state.effective_principal.len() > 120
		|| state.proposal_sha256.len() != 32
		|| state.objects.len() > MAX_MIGRATION_OBJECTS
	{
		return false;
	}
	if let Some(archive) = &state.archive {
		if !valid_key(&archive.key)
			|| archive.ciphertext_sha256.as_ref().is_some_and(|d| d.len() != 32)
		{
			return false;
		}
	}
	if let Some(head) = &state.initial_head {
		if !valid_key(&head.key)
			|| head.ciphertext_sha256.len() != 32
			|| state.archive.as_ref().is_some_and(|a| a.key == head.key)
		{
			return false;
		}
	}
	let mut keys = HashSet::new();
	state.objects.iter().all(|object| {
		valid_key(&object.key)
			&& object.ciphertext_sha256.len() == 32
			&& keys.insert(object.key.as_str())
			&& state.initial_head.as_ref().map_or(true, |h| h.key != object.key)
			&& state.archive.as_ref().map_or(true, |a| {
				a.key != object.key
					|| a.ciphertext_sha256.as_ref() == Some(&object.ciphertext_sha256)
			})
	})
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::migrations::MIGRATIONS;
	use crate::postgres_store::{drop_database, PostgresPlaintextBackend};
	use prost::Message;
	use tokio_postgres::NoTls;

	const POSTGRES_ENDPOINT: &str = "postgresql://postgres:postgres@localhost:5432";
	const MIGRATION_ID: &str = "0f8b6a5e-3c1d-4e2f-9a7b-1c2d3e4f5a6b";

	async fn store(db_name: &str) -> PostgresPlaintextBackend {
		let _ = drop_database(POSTGRES_ENDPOINT, db_name, NoTls).await;
		let store = PostgresPlaintextBackend::new(POSTGRES_ENDPOINT, db_name).await.unwrap();
		store.migrate_vss_database(MIGRATIONS).await.unwrap();
		store
	}

	fn request(store_id: &str) -> GetStoreMigrationStateRequest {
		GetStoreMigrationStateRequest { store_id: store_id.to_string() }
	}

	fn committed(objects: Vec<MigrationObject>) -> GetStoreMigrationStateResponse {
		GetStoreMigrationStateResponse {
			epoch: 1,
			required_protocol: MIGRATION_PROTOCOL.to_string(),
			migration_id: MIGRATION_ID.to_string(),
			proposal_sha256: vec![1; 32],
			archive: Some(MigrationArchive { key: "archive".into(), ciphertext_sha256: None }),
			initial_head: Some(MigrationObject {
				key: "head".into(),
				ciphertext_sha256: vec![2; 32],
			}),
			objects,
			effective_principal: "user".into(),
			store_id: "store".into(),
		}
	}

	#[tokio::test]
	async fn a_store_without_a_migration_record_is_legacy() {
		let store = store("migration_state_legacy_test").await;
		let state = store.get_store_migration_state("user".into(), request("store")).await.unwrap();

		let expected = GetStoreMigrationStateResponse {
			effective_principal: "user".into(),
			store_id: "store".into(),
			..Default::default()
		};
		assert_eq!(state, expected);
		// Readers reject a legacy reply carrying any policy field: only the principal (8)
		// and store (9) go on the wire.
		assert_eq!(
			state.encode_to_vec(),
			[0x42, 4, b'u', b's', b'e', b'r', 0x4a, 5, b's', b't', b'o', b'r', b'e']
		);
	}

	#[tokio::test]
	async fn a_committed_migration_is_served_for_its_own_principal_and_store() {
		let db_name = "migration_state_committed_test";
		let store = store(db_name).await;
		let conn = store.pool.get().await.unwrap();
		conn.execute(
			"INSERT INTO vss_migration_state (user_token, store_id, epoch, required_protocol, migration_id,
			    proposal_sha256, archive_key, initial_head_key, initial_head_ciphertext_sha256)
			VALUES ('user', 'store', 1, 'bitkit-migration-v1', $1::text::uuid, $2, 'archive', 'head', $3)",
			&[&MIGRATION_ID, &vec![1u8; 32], &vec![2u8; 32]],
		)
		.await
		.unwrap();
		for (key, digest) in [("b", 4u8), ("a", 3u8)] {
			conn.execute(
				"INSERT INTO vss_migration_object VALUES ('user', 'store', $1, $2)",
				&[&key, &vec![digest; 32]],
			)
			.await
			.unwrap();
		}
		drop(conn);

		let state = store.get_store_migration_state("user".into(), request("store")).await.unwrap();
		let expected = committed(vec![
			MigrationObject { key: "a".into(), ciphertext_sha256: vec![3; 32] },
			MigrationObject { key: "b".into(), ciphertext_sha256: vec![4; 32] },
		]);
		assert_eq!(state, expected);

		// Another principal with the same store id, and another store of this principal,
		// stay legacy.
		let other =
			store.get_store_migration_state("other".into(), request("store")).await.unwrap();
		assert_eq!(other.epoch, 0);
		assert_eq!(other.effective_principal, "other");
		let other =
			store.get_store_migration_state("user".into(), request("store2")).await.unwrap();
		assert_eq!(other.epoch, 0);
	}

	#[tokio::test]
	async fn an_ldk_only_migration_without_archive_or_head_is_served() {
		let store = store("migration_state_ldk_only_test").await;
		let conn = store.pool.get().await.unwrap();
		conn.execute(
			"INSERT INTO vss_migration_state (user_token, store_id, epoch, required_protocol, migration_id, proposal_sha256)
			VALUES ('user', 'store', 1, 'bitkit-migration-v1', $1::text::uuid, $2)",
			&[&MIGRATION_ID, &vec![1u8; 32]],
		)
		.await
		.unwrap();
		drop(conn);

		let state = store.get_store_migration_state("user".into(), request("store")).await.unwrap();
		assert_eq!(state.epoch, 1);
		assert_eq!((state.archive, state.initial_head), (None, None));
		assert!(state.objects.is_empty());
	}

	#[tokio::test]
	async fn a_user_token_readers_cant_hold_is_an_auth_error() {
		let store = store("migration_state_user_token_test").await;
		for user_token in [String::new(), "u".repeat(121), "a\0b".to_string()] {
			let result = store.get_store_migration_state(user_token, request("store")).await;
			assert!(matches!(result, Err(VssError::AuthError(_))));
		}
	}

	#[tokio::test]
	async fn the_logged_hash_matches_the_documented_query() {
		assert_eq!(log_id("abc"), "ba7816bf8f01cfea");
		let store = store("logged_hash_query_test").await;
		let conn = store.pool.get().await.unwrap();
		let row = conn
			.query_one("SELECT left(encode(sha256(convert_to($1, 'UTF8')), 'hex'), 16)", &[&"üser"])
			.await
			.unwrap();
		assert_eq!(row.get::<_, String>(0), log_id("üser"));
	}

	#[tokio::test]
	async fn an_empty_or_overlong_store_id_is_an_invalid_request() {
		let db_name = "migration_state_store_id_test";
		let store = store(db_name).await;
		for store_id in [String::new(), "s".repeat(121), "a\0b".to_string()] {
			let result = store.get_store_migration_state("user".into(), request(&store_id)).await;
			assert!(matches!(result, Err(VssError::InvalidRequestError(_))));
		}
		assert!(store
			.get_store_migration_state("user".into(), request(&"é".repeat(120)))
			.await
			.is_ok());
	}

	#[test]
	fn a_state_readers_would_reject_is_never_served() {
		let object =
			|key: &str, d: u8| MigrationObject { key: key.into(), ciphertext_sha256: vec![d; 32] };
		assert!(is_valid_committed_state(&committed(vec![object("a", 3)])));

		let invalid = [
			committed(vec![object("a", 3), object("a", 4)]),
			committed(vec![object("head", 3)]),
			committed(vec![object("global_version", 3)]),
			committed((0..33).map(|i| object(&i.to_string(), 3)).collect()),
			committed(vec![MigrationObject { key: "a".into(), ciphertext_sha256: vec![3; 31] }]),
			// The archive is recorded as absent, so it can't also be a present object.
			committed(vec![object("archive", 3)]),
		];
		for state in invalid {
			assert!(!is_valid_committed_state(&state));
		}

		let mut state = committed(vec![object("archive", 3)]);
		state.archive.as_mut().unwrap().ciphertext_sha256 = Some(vec![3; 32]);
		assert!(is_valid_committed_state(&state));
	}
}
