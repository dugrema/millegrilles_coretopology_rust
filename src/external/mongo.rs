use millegrilles_common_rust::bson::doc;
use millegrilles_common_rust::constantes::*;
use millegrilles_common_rust::error::Error as CommonError;
use millegrilles_common_rust::mongo_dao::{ChampIndex, IndexOptions, MongoDao};
use millegrilles_common_rust::mongodb::results::UpdateResult;

pub const COLLECTION_NAME_REDOLOG: &str = "CoreTopology/redolog";
pub const COLLECTION_NAME_TRACKING: &str = "CoreTopology/tracking";
pub const INDEX_REDO_LOG_ID: &str = "redo_log_id";

pub const COLLECTION_DOMAINS: &str = "CoreTopologie/domains";
pub const COLLECTION_CONFIGURED_APPLICATIONS_V2: &str = "CoreTopologie/instances/configuredApplicationsV2";
pub const COLLECTION_FILEHOSTINGCONFIGURATION: &str = "CoreTopologie/filehostingConfiguration";
pub const COLLECTION_FILEHOSTS: &str = "CoreTopologie/filehosts";
pub const COLLECTION_FILECONTROLERS: &str = "CoreTopologie/filecontrolers";
pub const COLLECTION_FILEHOSTING_FUUIDS: &str = "CoreTopologie/filehostingFuuids";
pub const COLLECTION_FILEHOSTING_TRANSFERS: &str = "CoreTopologie/filehostingTransfers";
pub const COLLECTION_FILEHOSTING_CLAIMS: &str = "CoreTopologie/filehostingClaims";
pub const COLLECTION_FILEHOSTING_VISITS: &str = "CoreTopologie/filehostingVisits";
pub const COLLECTION_FILEHOSTING_SYNC_STATUS: &str = "CoreTopologie/filehostingSyncStatus";
pub const COLLECTION_INSTANCE_STATUS_V2: &str = "CoreTopologie/instances/statusV2";
pub const COLLECTION_INSTANCE_CONFIGURATION: &str = "CoreTopologie/instances/configuration";
pub const COLLECTION_CONFIGURATION_FILES: &str = "CoreTopologie/configuration/files";
pub const COLLECTION_CONFIGURATION_PROPERTIES: &str = "CoreTopologie/configuration/properties";
pub const COLLECTION_BACKUP_KEYS: &str = "CoreTopologie/backup_keys";

pub const INDEX_DOMAINE: &str = "domaine";

pub const CHAMP_DOMAINE: &str = "domaine";
pub const CHAMP_INSTANCE_ID: &str = "instance_id";

pub const FIELD_CONFIGURATION_FILEHOST_DEFAULT: &str = "filehost.default";
pub const FIELD_CONFIGURATION_FILECONTROLER_PRIMARY: &str = "filecontroler.primary";
pub const FIELD_LAST_CLAIM_DATE: &str = "last_claim_date";
pub const FIELD_UNCLAIM_CHECK_DATE: &str = "unclaim_check";
pub const FIELD_JOB_PICKED_UP: &str = "job_picked_up";

pub const FIELD_DOMAIN: &str = "domaine";
pub const FIELD_DATE_MODIFIED: &str = "modified";
pub const FIELD_BACKUP_VERSION: &str = "backup_version";

pub async fn create_index_mongodb(db: &dyn MongoDao) -> Result<(), CommonError> {
    db.create_index(
        COLLECTION_NAME_REDOLOG,
        vec!(
            ChampIndex { nom_champ: String::from(TRANSACTION_CHAMP_ID), direction: 1 },
        ),
        Some(IndexOptions {
            nom_index: Some(String::from(INDEX_REDO_LOG_ID)),
            unique: true,
        }),
    ).await?;

    db.create_index(
        COLLECTION_NAME_REDOLOG,
        vec!(
            ChampIndex { nom_champ: String::from(FIELD_PROCESSED), direction: 1 },
        ),
        Some(IndexOptions {
            nom_index: Some(String::from(INDEX_DATE_PROCESSED)),
            unique: false,
        }),
    ).await?;

    db.create_index(
        COLLECTION_NAME_TRACKING,
        vec!(
            ChampIndex { nom_champ: String::from(FIELD_BID), direction: 1 },
        ),
        Some(IndexOptions {
            nom_index: Some(String::from(INDEX_BID)),
            unique: true,
        }),
    ).await?;

    db.create_index(
        COLLECTION_NAME_TRACKING,
        vec!(
            ChampIndex { nom_champ: String::from(FIELD_DATE_PROCESSED), direction: 1 },
        ),
        Some(IndexOptions {
            nom_index: Some(String::from(INDEX_DATE_PROCESSED)),
            unique: false,
        })
    ).await?;

    db.create_index(
        COLLECTION_INSTANCE_STATUS_V2,
        vec!(
            ChampIndex { nom_champ: String::from("instance_id"), direction: 1 },
        ),
        Some(IndexOptions {
            nom_index: Some(String::from("server_instance_id")),
            unique: true,
        })
    ).await?;

    db.create_index(
        COLLECTION_INSTANCE_CONFIGURATION,
        vec!(
            ChampIndex { nom_champ: String::from("instance_id"), direction: 1 },
            ChampIndex { nom_champ: String::from("name"), direction: 1 },
        ),
        Some(IndexOptions {
            nom_index: Some(String::from("unique_id")),
            unique: true,
        })
    ).await?;

    db.create_index(
        COLLECTION_CONFIGURED_APPLICATIONS_V2,
        vec!(
            ChampIndex { nom_champ: String::from("instance_id"), direction: 1 },
        ),
        Some(IndexOptions {
            nom_index: Some(String::from("unique_id")),
            unique: true,
        })
    ).await?;

    db.create_index(
        COLLECTION_DOMAINS,
        vec!(
            ChampIndex { nom_champ: String::from(CHAMP_DOMAINE), direction: 1 },
        ),
        Some(IndexOptions {
            nom_index: Some(String::from(INDEX_DOMAINE)),
            unique: true,
        })
    ).await?;

    db.create_index(
        COLLECTION_FILEHOSTS,
        vec!(
            ChampIndex { nom_champ: String::from("filehost_id"), direction: 1 },
        ),
        Some(IndexOptions {
            nom_index: Some(String::from("filehost_unique")),
            unique: true,
        })
    ).await?;

    db.create_index(
        COLLECTION_FILEHOSTING_FUUIDS,
        vec!(
            ChampIndex { nom_champ: String::from("fuuid"), direction: 1 },
        ),
        Some(IndexOptions {
            nom_index: Some(String::from("fuuids")),
            unique: true,
        })
    ).await?;

    db.create_index(
        COLLECTION_FILEHOSTING_TRANSFERS,
        vec!(
            ChampIndex { nom_champ: String::from("destination_filehost_id"), direction: 1 },
            ChampIndex { nom_champ: String::from("fuuid"), direction: 1 },
        ),
        Some(IndexOptions {
            nom_index: Some(String::from("filehost_fuuid")),
            unique: true,
        })
    ).await?;

    db.create_index(
        COLLECTION_FILEHOSTING_SYNC_STATUS,
        vec!(
            ChampIndex { nom_champ: String::from("claimer_type"), direction: 1 },
            ChampIndex { nom_champ: String::from("claimer"), direction: 1 },
        ),
        Some(IndexOptions {
            nom_index: Some(String::from("claimers")),
            unique: true,
        })
    ).await?;


    db.create_index(
        COLLECTION_CONFIGURATION_FILES,
        vec!(
            ChampIndex { nom_champ: String::from("file_id"), direction: 1 },
        ),
        Some(IndexOptions {
            nom_index: Some(String::from("file_id")),
            unique: true,
        })
    ).await?;

    db.create_index(
        COLLECTION_CONFIGURATION_FILES,
        vec!(
            ChampIndex { nom_champ: String::from("filename"), direction: 1 },
        ),
        Some(IndexOptions {
            nom_index: Some(String::from("filename")),
            unique: true,
        })
    ).await?;

    db.create_index(
        COLLECTION_CONFIGURATION_PROPERTIES,
        vec!(
            ChampIndex { nom_champ: String::from("file_id"), direction: 1 },
            ChampIndex { nom_champ: String::from("key"), direction: 1 },
        ),
        Some(IndexOptions {
            nom_index: Some(String::from("file_key")),
            unique: true,
        })
    ).await?;

    Ok(())
}

pub async fn set_backup_version(mongo: &dyn MongoDao, domain: &str, version: &str) -> Result<UpdateResult, CommonError> {
    // Backup complete et on a une version - conserver pour le domaine
    let filtre = doc!{ FIELD_DOMAIN: domain };
    let ops = doc!{
                "$set": { FIELD_BACKUP_VERSION: &version },
                "$currentDate": { FIELD_DATE_MODIFIED: true },
            };
    let collection = mongo.get_collection(COLLECTION_DOMAINS)?;
    Ok(collection.update_one(filtre, ops).await?)
}
