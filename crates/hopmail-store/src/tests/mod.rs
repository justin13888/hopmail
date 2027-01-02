//! The whole store, on volumes in temporary directories.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hopmail_model::contract::{Desk, Person};
use hopmail_model::memory::FakeParser;
use hopmail_model::{Protocol, Session};

use crate::account::Account;
use crate::{OpenError, Settings, VolumeStore};

mod contract;
mod damage;
mod limits;
mod logs;
mod reopen;
mod restore;
mod upkeep;
mod volume;

/// A place for a volume, with its root key beside it.
struct Place(tempfile::TempDir);

impl Place {
    fn new() -> Self {
        let place = Self(tempfile::tempdir().unwrap());
        fs::create_dir(place.volume()).unwrap();
        place
    }

    fn volume(&self) -> PathBuf {
        self.0.path().join("volume")
    }

    fn root_key(&self) -> PathBuf {
        self.0.path().join("root-key")
    }

    fn settings(&self) -> Settings {
        Settings::new(self.volume(), self.root_key())
    }

    async fn open(&self) -> Result<VolumeStore, OpenError> {
        VolumeStore::open(self.settings(), Arc::new(FakeParser)).await
    }

    /// The same bytes somewhere else: what there'd be if the process were killed now.
    fn copy(&self) -> Self {
        let copy = Self(tempfile::tempdir().unwrap());
        for path in self.files() {
            let to = copy.0.path().join(&path);
            fs::create_dir_all(to.parent().unwrap()).unwrap();
            fs::copy(self.0.path().join(&path), to).unwrap();
        }
        copy
    }

    /// Every file here, by its path from here.
    fn files(&self) -> Vec<PathBuf> {
        let mut files = Vec::new();
        let mut dirs = vec![self.0.path().to_owned()];
        while let Some(dir) = dirs.pop() {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_dir() {
                    dirs.push(entry.path());
                } else {
                    let path = entry.path();
                    files.push(path.strip_prefix(self.0.path()).unwrap().to_owned());
                }
            }
        }
        files.sort();
        files
    }

    /// The files here whose path has this in it.
    fn files_in(&self, part: &str) -> Vec<PathBuf> {
        let mut files = self.files();
        files.retain(|path| path.to_str().unwrap().contains(part));
        files
    }

    fn at(&self, path: impl AsRef<Path>) -> PathBuf {
        self.0.path().join(path)
    }
}

/// A store with one person signed in, and a closer look at it.
struct Bench {
    place: Place,
    store: Arc<VolumeStore>,
    desk: Desk,
}

impl Bench {
    async fn new() -> Self {
        let place = Place::new();
        let store = Arc::new(place.open().await.unwrap());
        let desk = Desk::new(store.clone()).await;
        Self { place, store, desk }
    }

    /// The store as it would be if the process were killed now and started again.
    async fn killed(&self) -> Self {
        Self::at(self.place.copy(), &self.desk.ada).await
    }

    /// Opens what's in `place`, as the same person.
    async fn at(place: Place, ada: &Person) -> Self {
        let store = Arc::new(place.open().await.unwrap());
        let session = ada.sign_in(&*store, Protocol::Mail).await;
        let desk = Desk {
            store: store.clone(),
            ada: ada.clone(),
            session,
        };
        Self { place, store, desk }
    }

    fn account(&self) -> Arc<Account> {
        self.store.world().of(self.desk.ada.account)
    }

    fn session(&self) -> &dyn Session {
        &*self.desk.session
    }
}
