// Copyright (c) 2025 IBM
//
// SPDX-License-Identifier: Apache-2.0
//

use super::{Attester, TeeEvidence};
use anyhow::*;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::env;

#[derive(Debug, Clone, Copy)]
pub struct SampleDeviceDetector {
    tee: kbs_types::Tee,
}

impl SampleDeviceDetector {
    pub const fn new() -> Self {
        Self {
            tee: kbs_types::Tee::SampleDevice,
        }
    }
}

impl Default for SampleDeviceDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl crate::TeeDetector for SampleDeviceDetector {
    fn get_attester_name(&self) -> &'static str {
        "sample-device-attester"
    }

    fn get_tee(&self) -> kbs_types::Tee {
        self.tee
    }

    fn detect_tee(&self) -> Result<Option<crate::BoxedAttester>> {
        // The sample device attester is enabled by an environment variable.
        if env::var("ENABLE_SAMPLE_DEVICE").is_err() {
            return Ok(None);
        }
        Ok(Some(Box::<SampleDeviceAttester>::default()))
    }
}

#[derive(Serialize, Deserialize, Debug)]
struct SampleDeviceEvidence {
    svn: String,
    report_data: String,
}

#[derive(Debug, Default)]
pub struct SampleDeviceAttester {}

#[async_trait::async_trait]
impl Attester for SampleDeviceAttester {
    fn get_tee(&self) -> kbs_types::Tee {
        kbs_types::Tee::SampleDevice
    }

    async fn get_evidence(&self, report_data: Vec<u8>) -> Result<TeeEvidence> {
        let evidence = SampleDeviceEvidence {
            svn: "2".to_string(),
            report_data: base64::engine::general_purpose::STANDARD.encode(report_data),
        };

        serde_json::to_value(&evidence).context("Failed to serialize sample evidence.")
    }
}
