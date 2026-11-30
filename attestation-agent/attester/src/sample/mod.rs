// Copyright (c) 2022 Alibaba Cloud
//
// SPDX-License-Identifier: Apache-2.0
//

use super::{Attester, TeeEvidence};
use anyhow::*;
use base64::Engine;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy)]
pub struct SampleDetector {
    tee: kbs_types::Tee,
}

impl SampleDetector {
    pub const fn new() -> Self {
        Self {
            tee: kbs_types::Tee::Sample,
        }
    }
}

impl Default for SampleDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl crate::TeeDetector for SampleDetector {
    fn get_attester_name(&self) -> &'static str {
        "sample-attester"
    }

    fn get_tee(&self) -> kbs_types::Tee {
        self.tee
    }

    fn detect_tee(&self) -> Result<Option<crate::BoxedAttester>> {
        // Sample attester is always supported.
        Ok(Some(Box::<SampleAttester>::default()))
    }
}

// A simple example of TEE evidence.
#[derive(Serialize, Deserialize, Debug)]
struct SampleQuote {
    svn: String,
    report_data: String,
}

#[derive(Debug, Default)]
pub struct SampleAttester {}

#[async_trait::async_trait]
impl Attester for SampleAttester {
    fn get_tee(&self) -> kbs_types::Tee {
        kbs_types::Tee::Sample
    }

    async fn get_evidence(&self, report_data: Vec<u8>) -> Result<TeeEvidence> {
        let evidence = SampleQuote {
            svn: "1".to_string(),
            report_data: base64::engine::general_purpose::STANDARD.encode(report_data),
        };

        serde_json::to_value(&evidence).context("Serialize sample evidence failed")
    }

    fn supports_runtime_measurement(&self) -> bool {
        false
    }
}
