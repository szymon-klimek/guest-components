// Copyright (c) 2026 NVIDIA Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

use crate::{Attester, TeeEvidence};
use anyhow::{Result, bail};

#[derive(Debug, Clone, Copy)]
pub struct NvDetector {
    tee: kbs_types::Tee,
}

impl NvDetector {
    pub const fn new() -> Self {
        Self {
            tee: kbs_types::Tee::Nvidia,
        }
    }
}

impl Default for NvDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl crate::TeeDetector for NvDetector {
    fn get_attester_name(&self) -> &'static str {
        "nvidia-attester"
    }

    fn get_tee(&self) -> kbs_types::Tee {
        self.tee
    }

    fn detect_tee(&self) -> anyhow::Result<Option<crate::BoxedAttester>> {
        Ok(None)
    }
}

#[derive(Debug, Default)]
pub struct NvAttester {}

#[async_trait::async_trait]
impl Attester for NvAttester {
    fn get_tee(&self) -> kbs_types::Tee {
        kbs_types::Tee::Nvidia
    }

    async fn get_evidence(&self, _report_data: Vec<u8>) -> Result<TeeEvidence> {
        bail!("NVIDIA attestation is not supported on this platform")
    }
}
