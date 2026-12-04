use std::sync::{Arc, Mutex};

use ehbp_core::{
    EHBPEvents as ev,
    Std::Wrappers as wrappers,
    EHBP::{self as core},
};

use crate::core::core_token;

// session: a mutex around one SessionStore value; every rule is SessionApply.
// The core's Session trait is implemented by Http over this store (http.rs).

#[rustfmt::skip]
pub(crate) struct Session {
    store: Mutex<Arc<ev::SessionStore>>,
}

#[rustfmt::skip]
impl Default for Session {
    fn default() -> Self {
        Session { store: Mutex::new(ev::_default::NewSession()) }
    }
}

#[rustfmt::skip]
impl Session {
    fn apply(&self, a: ev::SessionAction) -> Arc<ev::SessionStore> {
        let mut store = self.store.lock().unwrap();
        *store = ev::_default::SessionApply(&store, &Arc::new(a));
        store.clone()
    }

    pub fn begin_session(&self) -> u64 {
        *self.apply(ev::SessionAction::Begin {}).generation()
    }

    pub fn publish_token(&self, generation: u64, exported_secret: &[u8], request_enc: &[u8]) {
        let token = core_token(exported_secret, request_enc);
        self.apply(ev::SessionAction::Publish { generation, token });
    }

    pub fn clear_token(&self, generation: u64) {
        self.apply(ev::SessionAction::Clear { generation });
    }

    /// The stored token, or none; never computes anything.
    pub fn token(&self) -> Option<Arc<core::Token>> {
        match self.store.lock().unwrap().token().as_ref() {
            wrappers::Option::Some { value } => Some(value.clone()),
            wrappers::Option::None {} => None,
        }
    }
}
