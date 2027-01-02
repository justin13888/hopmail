//! Which store and which parser stand behind the contract. Nothing else here names them.

use std::sync::Arc;

use hopmail_model::{Parser, Parsers};
use hopmail_parse::MessageReader;
use hopmail_store::VolumeStore;
pub use hopmail_store::{Found, look, make_root_key};

use crate::role::StoreSettings;

/// Opens the volume, inside the store's process, reading messages with `parsers`.
pub async fn store(
    settings: &StoreSettings,
    parsers: Arc<dyn Parsers>,
) -> Result<VolumeStore, String> {
    if !settings.volume.is_dir() {
        let volume = settings.volume.display();
        return Err(format!(
            "there's no volume at {volume}: mount it, or make one with `hopmail-server init`"
        ));
    }
    let settings = hopmail_store::Settings::new(&settings.volume, &settings.root_key);
    let opened = VolumeStore::open(settings, parsers).await;
    opened.map_err(|e| e.to_string())
}

/// What reads messages, inside a parser's process.
pub fn parser() -> Arc<dyn Parser> {
    Arc::new(MessageReader::new())
}
