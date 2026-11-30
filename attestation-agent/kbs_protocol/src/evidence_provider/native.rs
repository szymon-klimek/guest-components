// Copyright (c) 2023 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

use std::collections::HashMap;

use async_trait::async_trait;
use attester::{Attesters, TeeEvidence};
use kbs_types::Tee;

use super::EvidenceProvider;

use crate::{Error, Result};

pub struct NativeEvidenceProvider {
    attesters: Attesters,
}

impl NativeEvidenceProvider {
    pub fn new() -> Result<Self> {
        let attesters = Attesters::new().map_err(|e| {
            Error::NativeEvidenceProvider(format!("failed to initialize attesters: {e}"))
        })?;
        Ok(Self { attesters })
    }
}

impl From<Attesters> for NativeEvidenceProvider {
    fn from(attesters: Attesters) -> Self {
        Self { attesters }
    }
}

#[async_trait]
impl EvidenceProvider for NativeEvidenceProvider {
    async fn primary_evidence(&self, runtime_data: Vec<u8>) -> Result<TeeEvidence> {
        let attester = self.attesters.get_primary_attester();
        attester
            .get_evidence(runtime_data)
            .await
            .map_err(|e| Error::GetEvidence(e.to_string()))
    }

    async fn get_additional_evidence(&self, runtime_data: Vec<u8>) -> Result<String> {
        let mut additional_evidences_map = HashMap::new();
        let attesters = self.attesters.get_additional_attesters();

        for attester in attesters.iter() {
            let evidence = attester
                .get_evidence(runtime_data.to_vec())
                .await
                .map_err(|e| Error::GetEvidence(e.to_string()))?;
            additional_evidences_map.insert(attester.get_tee(), evidence);
        }

        if additional_evidences_map.is_empty() {
            return Ok("".into());
        }

        let additional_evidences = serde_json::to_string(&additional_evidences_map)
            .map_err(|e| Error::GetEvidence(e.to_string()))?;

        Ok(additional_evidences)
    }

    async fn get_tee_type(&self) -> Result<Tee> {
        Ok(self.attesters.get_primary_tee())
    }
}
