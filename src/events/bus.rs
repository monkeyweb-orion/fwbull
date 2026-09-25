/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use crate::events::SecurityEvent;
use tokio::sync::broadcast::{self, Receiver, Sender};
use tracing::{debug, warn};

pub const DEFAULT_EVENT_CHANNEL_CAPACITY: usize = 512;

#[derive(Clone)]
pub struct EventBus {
    sender: Sender<SecurityEvent>,
}

impl EventBus {
    pub fn new(capacity: usize) -> Self {
        let (sender, _) = broadcast::channel(capacity);
        Self { sender }
    }

    pub fn default_bus() -> Self {
        Self::new(DEFAULT_EVENT_CHANNEL_CAPACITY)
    }

    pub fn publish(&self, event: SecurityEvent) {
        if self.sender.receiver_count() > 0 {
            match self.sender.send(event) {
                Ok(receiver_count) => {
                    debug!("Published security event to {} listeners", receiver_count);
                }
                Err(e) => {
                    warn!("Failed to publish security event to event bus: {}", e);
                }
            }
        }
    }

    pub fn subscribe(&self) -> Receiver<SecurityEvent> {
        self.sender.subscribe()
    }

    pub fn receiver_count(&self) -> usize {
        self.sender.receiver_count()
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::default_bus()
    }
}
