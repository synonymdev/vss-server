pub(crate) const DB_VERSION_COLUMN: &str = "db_version";
#[cfg(test)]
pub(crate) const MIGRATION_LOG_COLUMN: &str = "upgrade_from";

pub(crate) const CHECK_DB_STMT: &str = "SELECT 1 FROM pg_database WHERE datname = $1";
pub(crate) const INIT_DB_CMD: &str = "CREATE DATABASE";
#[cfg(test)]
pub(crate) const DROP_DB_CMD: &str = "DROP DATABASE";
/// Advisory lock key held while migrations run, so concurrent replicas apply them once.
pub(crate) const MIGRATION_LOCK_KEY: i64 = 0x7673_735f_6d69_6772; // "vss_migr"
pub(crate) const MIGRATION_LOCK_STMT: &str = "SELECT pg_advisory_xact_lock($1);";
pub(crate) const HAS_VERSION_TABLE_STMT: &str = "SELECT to_regclass('vss_db_version') IS NOT NULL;";
pub(crate) const GET_VERSION_STMT: &str = "SELECT db_version FROM vss_db_version;";
pub(crate) const UPDATE_VERSION_STMT: &str = "UPDATE vss_db_version SET db_version=$1;";
pub(crate) const LOG_MIGRATION_STMT: &str = "INSERT INTO vss_db_upgrades VALUES($1);";
#[cfg(test)]
pub(crate) const GET_MIGRATION_LOG_STMT: &str = "SELECT upgrade_from FROM vss_db_upgrades;";

// APPEND-ONLY list of migration statements
//
// Each statement MUST be applied in-order, and only once per database.
//
// We make an exception for the vss_db table creation statement, as users of VSS could have initialized the table
// themselves.
pub(crate) const MIGRATIONS: &[&str] = &[
	"CREATE TABLE vss_db_version (db_version INTEGER);",
	"INSERT INTO vss_db_version VALUES(1);",
	// A write-only log of all the migrations performed on this database, useful for debugging and testing
	"CREATE TABLE vss_db_upgrades (upgrade_from INTEGER);",
	// We do not complain if the table already exists, as users of VSS could have already created this table
	"CREATE TABLE IF NOT EXISTS vss_db (
	    user_token character varying(120) NOT NULL CHECK (user_token <> ''),
	    store_id character varying(120) NOT NULL CHECK (store_id <> ''),
	    key character varying(600) NOT NULL,
	    value bytea NULL,
	    version bigint NOT NULL,
	    created_at TIMESTAMP WITH TIME ZONE,
	    last_updated_at TIMESTAMP WITH TIME ZONE,
	    PRIMARY KEY (user_token, store_id, key)
	);",
	// Fork-only and deployed: these two entries (indexes 4 and 5) must stay here. Upstream
	// lightningdevkit/vss-server uses indexes 4 to 6 for other statements; an upstream sync
	// appends those after these two (they use IF EXISTS / IF NOT EXISTS, so they apply cleanly).
	//
	// Committed migration policy of a store (`getStoreMigrationState`). A store with no row
	// is legacy. Only epoch 1 rows are stored; the checks keep each row a valid
	// `bitkit-migration-v1` state.
	"CREATE TABLE vss_migration_state (
	    user_token character varying(120) NOT NULL CHECK (user_token <> ''),
	    store_id character varying(120) NOT NULL CHECK (store_id <> ''),
	    epoch bigint NOT NULL CHECK (epoch = 1),
	    required_protocol text NOT NULL CHECK (required_protocol = 'bitkit-migration-v1'),
	    migration_id uuid NOT NULL,
	    proposal_sha256 bytea NOT NULL CHECK (octet_length(proposal_sha256) = 32),
	    archive_key character varying(600) NULL CHECK (archive_key <> ''),
	    archive_ciphertext_sha256 bytea NULL CHECK (octet_length(archive_ciphertext_sha256) = 32),
	    initial_head_key character varying(600) NULL CHECK (initial_head_key <> ''),
	    initial_head_ciphertext_sha256 bytea NULL CHECK (octet_length(initial_head_ciphertext_sha256) = 32),
	    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
	    CHECK (archive_key IS NOT NULL OR archive_ciphertext_sha256 IS NULL),
	    CHECK ((initial_head_key IS NULL) = (initial_head_ciphertext_sha256 IS NULL)),
	    CHECK (archive_key <> initial_head_key),
	    PRIMARY KEY (user_token, store_id)
	);",
	// Component objects of a committed migration, keyed like `vss_db`.
	"CREATE TABLE vss_migration_object (
	    user_token character varying(120) NOT NULL,
	    store_id character varying(120) NOT NULL,
	    key character varying(600) NOT NULL CHECK (key <> ''),
	    ciphertext_sha256 bytea NOT NULL CHECK (octet_length(ciphertext_sha256) = 32),
	    PRIMARY KEY (user_token, store_id, key),
	    FOREIGN KEY (user_token, store_id) REFERENCES vss_migration_state (user_token, store_id) ON DELETE CASCADE
	);",
];
#[cfg(test)]
pub(crate) const DUMMY_MIGRATION: &str = "SELECT 1 WHERE FALSE;";
